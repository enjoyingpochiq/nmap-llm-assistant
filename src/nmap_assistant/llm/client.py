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

import httpx

from nmap_assistant.llm.explanation import (
    Explanation,
    parse_explanation,
)
from nmap_assistant.llm.interpretation import Interpretation, parse_interpretation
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
    def _post(self, path: str, payload: dict, timeout: float) -> dict:
        """Realiza una petición POST a la API de Ollama.

        Cada llamada usa un cliente httpx nuevo. La sobrecarga es mínima
        en comparación con la inferencia y evita problemas de conexiones
        keep-alive bloqueadas tras una llamada larga.
        """
        url = f"{self.host}{path}"
        try:
            with httpx.Client(timeout=timeout) as client:
                response = client.post(url, json=payload)
                response.raise_for_status()
                return response.json()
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

    # ─── Health check ────────────────────────────────────────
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
        return self._invoke_generate(prompt)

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
        return self._invoke_generate(prompt)

    def _invoke_generate(self, prompt: str) -> str:
        """Llamada compartida a /api/generate con el system prompt configurado."""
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
        data = self._post("/api/generate", payload, timeout=self.request_timeout)
        return data.get("response", "").strip()

    # ─── Interpretación de resultados ────────────────────────
    def interpret_results(
        self,
        user_instruction: str,
        command: str,
        nmap_output: str,
    ) -> Interpretation:
        """Genera una interpretación en lenguaje natural de la salida de Nmap.

        Cubre RF-05 (resumen interpretado) y RF-06 (sugerencias de acciones
        complementarias). Usa un system prompt distinto del de generación
        de comandos: en español y orientado a producir JSON estructurado.

        Args:
            user_instruction: Instrucción original del usuario.
            command: Comando Nmap que se ejecutó.
            nmap_output: Salida bruta de Nmap (stdout).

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
        # Para la interpretación necesitamos respuesta multi-línea (JSON
        # con varias claves), por lo que NO usamos stop=["\n"]. Subimos
        # también num_predict porque el JSON es más largo que un comando.
        payload = {
            "model": self.model,
            "system": system_prompt,
            "prompt": prompt,
            "stream": False,
            "keep_alive": self.keep_alive,
            "format": "json",  # Ollama: fuerza salida JSON cuando el modelo lo soporta.
            "options": {
                "temperature": self.temperature,
                "num_predict": 1500 if self.rich_interpretation else 1024,
            },
        }
        data = self._post("/api/generate", payload, timeout=self.interpretation_timeout)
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
        data = self._post("/api/generate", payload, timeout=self.interpretation_timeout)
        raw = data.get("response", "").strip()
        return parse_explanation(raw)
