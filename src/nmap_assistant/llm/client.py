"""Cliente para la API de Ollama.

Notas de implementación:

- Se utiliza ``httpx`` directamente en lugar del cliente de la biblioteca
  ``ollama`` para tener control explícito sobre los timeouts y evitar el
  problema observado en ``ollama>=0.4`` donde la segunda llamada
  consecutiva con el mismo cliente puede quedar bloqueada
  indefinidamente cuando la conexión keep-alive queda en estado inválido.

- Cada llamada se realiza con timeout explícito y, ante una respuesta
  problemática, se reabre la conexión.
"""

from __future__ import annotations

import json
from typing import Callable, Iterator

import httpx

from nmap_assistant.llm.explanation import (
    Explanation,
    parse_explanation,
)
from nmap_assistant.llm.interpretation import Interpretation, parse_interpretation
from nmap_assistant.telemetry import get_collector
from nmap_assistant.llm.prompts import (
    SYSTEM_PROMPT_EXPLAIN,
    SYSTEM_PROMPT_GENERATE,
    SYSTEM_PROMPT_INTERPRET,
    SYSTEM_PROMPT_INTERPRET_FAST,
    SYSTEM_PROMPT_INTERPRET_RICH,
    build_explain_prompt,
    build_generation_prompt,
    build_interpretation_prompt,
    build_regeneration_prompt,
    sanitize_nmap_output_for_llm,
)


class OllamaConnectionError(Exception):
    """Error al comunicarse con el servicio Ollama."""


class OllamaGenerationError(Exception):
    """Error durante la generación de la respuesta del modelo."""


class OllamaTimeoutError(OllamaGenerationError):
    """La inferencia ha superado el timeout configurado."""


class OllamaClient:
    """Cliente para la API REST de Ollama.

    Args:
        host: URL del servidor Ollama.
        model: Nombre del modelo a utilizar.
        temperature: Temperatura de muestreo. Para generación de comandos
            interesa un valor bajo (más determinista).
        request_timeout: Timeout total para una petición de generación,
            en segundos. La inferencia en CPU con LLaMA 3 8B puede tardar
            entre 30 y 90 segundos por respuesta, por lo que este valor
            debe ser generoso.
        keep_alive: Cuánto tiempo mantiene Ollama el modelo en memoria tras
            la última petición. Acelera las llamadas siguientes.
    """

    def __init__(
        self,
        host: str,
        model: str,
        temperature: float = 0.1,
        request_timeout: float = 180.0,
        interpretation_timeout: float = 600.0,
        keep_alive: str = "10m",
        rich_interpretation: bool = False,
    ) -> None:
        self.host = host.rstrip("/")
        self.model = model
        self.temperature = temperature
        self.request_timeout = request_timeout
        self.interpretation_timeout = interpretation_timeout
        self.keep_alive = keep_alive
        # En perfil GPU activamos la interpretación enriquecida (incluye
        # ``why_matters`` en los hallazgos y permite resúmenes algo más
        # largos). En CPU lo dejamos en False por velocidad.
        self.rich_interpretation = rich_interpretation

    # ─── Utilidades internas ─────────────────────────────────
    def _post(
        self,
        path: str,
        payload: dict,
        timeout: float,
        operation: str | None = None,
    ) -> dict:
        """Realiza una petición POST a la API de Ollama.

        Cada llamada usa un cliente httpx nuevo. La sobrecarga es mínima
        en comparación con la inferencia y evita problemas de conexiones
        keep-alive bloqueadas tras una llamada larga.

        Si se especifica ``operation``, los contadores de coste de la
        respuesta (``prompt_eval_count``, ``eval_count``,
        ``total_duration``) se registran en el colector de telemetría.
        Esto se hace de forma transparente, sin que el llamante tenga
        que duplicar lógica de medición.
        """
        url = f"{self.host}{path}"
        try:
            with httpx.Client(timeout=timeout) as client:
                response = client.post(url, json=payload)
                response.raise_for_status()
                data = response.json()
        except httpx.TimeoutException as e:
            raise OllamaTimeoutError(
                f"La petición a Ollama ha excedido el timeout de "
                f"{timeout:.0f}s. La inferencia en CPU puede ser lenta; "
                f"considera aumentar el timeout o usar un modelo más pequeño."
            ) from e
        except httpx.ConnectError as e:
            raise OllamaConnectionError(
                f"No se puede conectar con Ollama en {self.host}: {e}"
            ) from e
        except httpx.HTTPStatusError as e:
            # Error del servidor: modelo no disponible, parámetros erróneos, etc.
            detail = ""
            try:
                detail = e.response.json().get("error", "")
            except (json.JSONDecodeError, ValueError):
                detail = e.response.text
            raise OllamaGenerationError(
                f"Error del servidor Ollama (HTTP {e.response.status_code}): "
                f"{detail}"
            ) from e
        except httpx.HTTPError as e:
            raise OllamaConnectionError(f"Error HTTP inesperado: {e}") from e

        # Telemetría: registro del coste de inferencia. Ollama puede no
        # devolver estos campos en respuestas truncadas, así que los
        # tratamos como opcionales sin romper si faltan.
        if operation is not None:
            try:
                get_collector().record_inference(
                    operation=operation,
                    prompt_tokens=data.get("prompt_eval_count", 0),
                    completion_tokens=data.get("eval_count", 0),
                    total_duration_ns=data.get("total_duration", 0),
                )
            except Exception:  # noqa: BLE001
                # La telemetría nunca debe romper el flujo del usuario.
                pass

        return data

    # ─── Health check ────────────────────────────────────────
    def _stream_collect(
        self,
        payload: dict,
        timeout: float,
        on_token: Callable[[str], None],
        operation: str,
    ) -> str:
        """Realiza la petición en modo streaming, invoca ``on_token`` por
        cada chunk recibido y devuelve el texto completo acumulado.

        Ollama serializa el stream como una secuencia de objetos JSON
        delimitados por saltos de línea ("NDJSON"). Cada uno contiene
        un campo ``response`` con un fragmento del texto y un flag
        ``done`` que pasa a ``true`` en el último mensaje. El último
        mensaje también incluye los contadores agregados
        (``prompt_eval_count``, ``eval_count``, ``total_duration``)
        que usamos para telemetría.

        Si la respuesta no se puede parsear como NDJSON o falla la
        conexión, propagamos las mismas excepciones que ``_post`` para
        mantener un comportamiento uniforme.
        """
        url = f"{self.host}/api/generate"
        chunks: list[str] = []
        final_counts: dict = {}
        try:
            with httpx.Client(timeout=timeout) as client:
                with client.stream("POST", url, json=payload) as response:
                    response.raise_for_status()
                    for line in response.iter_lines():
                        if not line:
                            continue
                        try:
                            obj = json.loads(line)
                        except json.JSONDecodeError:
                            # Línea malformada: la saltamos sin romper el
                            # stream. Las que sigan probablemente serán
                            # válidas.
                            continue
                        chunk = obj.get("response", "")
                        if chunk:
                            chunks.append(chunk)
                            try:
                                on_token(chunk)
                            except Exception:  # noqa: BLE001
                                # Un fallo en el callback de UI no debe
                                # interrumpir la inferencia ni hacer perder
                                # los tokens ya generados.
                                pass
                        if obj.get("done"):
                            final_counts = obj
        except httpx.TimeoutException as e:
            raise OllamaTimeoutError(
                f"La petición a Ollama ha excedido el timeout de "
                f"{timeout:.0f}s (modo streaming)."
            ) from e
        except httpx.ConnectError as e:
            raise OllamaConnectionError(
                f"No se puede conectar con Ollama en {self.host}: {e}"
            ) from e
        except httpx.HTTPStatusError as e:
            raise OllamaGenerationError(
                f"Error del servidor Ollama (HTTP {e.response.status_code})"
            ) from e
        except httpx.HTTPError as e:
            raise OllamaConnectionError(f"Error HTTP inesperado: {e}") from e

        # Telemetría: registramos los contadores del mensaje final.
        if final_counts:
            try:
                get_collector().record_inference(
                    operation=operation,
                    prompt_tokens=final_counts.get("prompt_eval_count", 0),
                    completion_tokens=final_counts.get("eval_count", 0),
                    total_duration_ns=final_counts.get("total_duration", 0),
                )
            except Exception:  # noqa: BLE001
                pass

        return "".join(chunks).strip()

    def health_check(self) -> str:
        """Verifica que el servicio Ollama está disponible y el modelo cargado.

        Returns:
            La respuesta del modelo a un prompt mínimo.

        Raises:
            OllamaConnectionError: Si no se puede contactar con Ollama.
            OllamaGenerationError: Si el modelo no está disponible.
        """
        payload = {
            "model": self.model,
            "prompt": "Responde con una sola palabra: OK",
            "stream": False,
            "keep_alive": self.keep_alive,
            "options": {"num_predict": 10},
        }
        # Health check: timeout más generoso porque incluye la carga inicial
        # del modelo en memoria, que en CPU puede tardar varios minutos la
        # primera vez.
        data = self._post("/api/generate", payload, timeout=600.0)
        return data.get("response", "").strip()

    # ─── Generación de comando ───────────────────────────────
    def generate_command(
        self,
        user_instruction: str,
        context: str = "",
    ) -> str:
        """Genera un comando Nmap a partir de una instrucción en lenguaje natural.

        Args:
            user_instruction: Instrucción del usuario.
            context: Contexto conversacional opcional con turnos previos
                (RF-10). Si está vacío, se opera como en una sesión nueva.

        Returns:
            La respuesta del modelo, ya recortada.

        Raises:
            OllamaGenerationError: Si la llamada al modelo falla.
            OllamaTimeoutError: Si la inferencia supera el timeout.
        """
        prompt = build_generation_prompt(user_instruction, context=context)
        return self._invoke_generate(prompt, operation="generate")

    def regenerate_command(
        self,
        user_instruction: str,
        rejected_command: str,
        rejection_reason: str,
        context: str = "",
    ) -> str:
        """Reintenta la generación tras un rechazo del validador.

        Cumple RF-02 y mantiene el contexto conversacional (RF-10).
        """
        prompt = build_regeneration_prompt(
            user_instruction,
            rejected_command,
            rejection_reason,
            context=context,
        )
        return self._invoke_generate(prompt, operation="regenerate")

    def _invoke_generate(self, prompt: str, operation: str = "generate") -> str:
        """Llamada compartida a /api/generate con el system prompt configurado.

        Args:
            prompt: Texto del prompt del usuario.
            operation: Etiqueta para la telemetría. "generate" para
                generaciones iniciales, "regenerate" para reintentos
                tras rechazo del validador.
        """
        payload = {
            "model": self.model,
            "system": SYSTEM_PROMPT_GENERATE,
            "prompt": prompt,
            "stream": False,
            "keep_alive": self.keep_alive,
            "options": {
                "temperature": self.temperature,
                "num_predict": 200,
                "stop": ["\n"],
            },
        }
        data = self._post(
            "/api/generate", payload,
            timeout=self.request_timeout, operation=operation,
        )
        return data.get("response", "").strip()

    # ─── Interpretación de resultados ────────────────────────
    def interpret_results(
        self,
        user_instruction: str,
        command: str,
        nmap_output: str,
        on_token: Callable[[str], None] | None = None,
    ) -> Interpretation:
        """Genera una interpretación en lenguaje natural de la salida de Nmap.

        Cubre RF-05 (resumen interpretado) y RF-06 (sugerencias de acciones
        complementarias). Usa un system prompt distinto del de generación
        de comandos: en español y orientado a producir JSON estructurado.

        Si se pasa ``on_token``, se activa el modo streaming: por cada
        chunk de respuesta que llega del servidor, se llama al callback
        con el texto del chunk. Esto permite que la CLI muestre la
        interpretación apareciendo progresivamente, lo que mejora
        sensiblemente la percepción de velocidad incluso si el tiempo
        total es el mismo. El JSON final se acumula y se parsea al
        finalizar la transferencia.

        En CPU el beneficio percibido es enorme (la generación tarda
        decenas de segundos a varios minutos, y ver palabras aparecer
        confirma que el sistema progresa). En GPU el beneficio es
        menor pero la API es consistente.

        Args:
            user_instruction: Instrucción original del usuario.
            command: Comando Nmap que se ejecutó.
            nmap_output: Salida bruta de Nmap (stdout).
            on_token: Callback opcional que se invoca por cada chunk
                de texto que llega en streaming. Si es None, se usa el
                modo no-streaming (más simple y más rápido a igualdad
                de tokens, pero sin feedback visual mientras se genera).

        Returns:
            Una Interpretation con resumen, hallazgos y sugerencias. Si el
            modelo devuelve algo que no se puede parsear como JSON, se
            devuelve una Interpretation con ``is_fallback=True``.

        Raises:
            OllamaGenerationError: Si la llamada al modelo falla.
            OllamaTimeoutError: Si la inferencia supera el timeout.
        """
        prompt = build_interpretation_prompt(
            user_instruction,
            command,
            sanitize_nmap_output_for_llm(nmap_output),
        )
        # Selecciona el system prompt según el perfil: rico (con
        # why_matters) en GPU, rápido en CPU.
        system_prompt = (
            SYSTEM_PROMPT_INTERPRET_RICH
            if self.rich_interpretation
            else SYSTEM_PROMPT_INTERPRET_FAST
        )
        # Si hay callback de streaming, activamos stream=True. Aun con
        # format=json, Ollama emite chunks del JSON parcial conforme
        # los va generando, lo que basta para mostrar progreso.
        use_stream = on_token is not None
        payload = {
            "model": self.model,
            "system": system_prompt,
            "prompt": prompt,
            "stream": use_stream,
            "keep_alive": self.keep_alive,
            "format": "json",  # Ollama: fuerza salida JSON cuando el modelo lo soporta.
            "options": {
                "temperature": self.temperature,
                "num_predict": 1500 if self.rich_interpretation else 1024,
            },
        }

        if use_stream:
            raw = self._stream_collect(
                payload, timeout=self.interpretation_timeout,
                on_token=on_token, operation="interpret",
            )
        else:
            data = self._post(
                "/api/generate", payload,
                timeout=self.interpretation_timeout, operation="interpret",
            )
            raw = data.get("response", "").strip()
        return parse_interpretation(raw)

    # ─── Explicación dry-run ─────────────────────────────────
    def explain_command(self, command: str) -> Explanation:
        """Genera una explicación didáctica de un comando Nmap (CU-03).

        Args:
            command: Comando Nmap ya validado.

        Returns:
            Explanation con resumen general y explicación por flag.

        Raises:
            OllamaGenerationError: Si la llamada al modelo falla.
            OllamaTimeoutError: Si la inferencia supera el timeout.
        """
        prompt = build_explain_prompt(command)
        payload = {
            "model": self.model,
            "system": SYSTEM_PROMPT_EXPLAIN,
            "prompt": prompt,
            "stream": False,
            "keep_alive": self.keep_alive,
            "format": "json",
            "options": {
                "temperature": self.temperature,
                "num_predict": 800,
            },
        }
        # Timeout intermedio: más que generación pero menos que interpretación.
        data = self._post(
            "/api/generate", payload,
            timeout=self.interpretation_timeout, operation="explain",
        )
        raw = data.get("response", "").strip()
        return parse_explanation(raw)
