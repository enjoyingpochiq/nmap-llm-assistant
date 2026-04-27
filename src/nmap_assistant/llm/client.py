"""Cliente para la API de Ollama.

En la iteración 2 se añade el método ``generate_command`` que envía una
instrucción del usuario al modelo y recupera el comando Nmap propuesto.
"""

from __future__ import annotations

import ollama
from ollama import ResponseError

from nmap_assistant.llm.prompts import SYSTEM_PROMPT_GENERATE, build_generation_prompt


class OllamaConnectionError(Exception):
    """Error al comunicarse con el servicio Ollama."""


class OllamaGenerationError(Exception):
    """Error durante la generación de la respuesta del modelo."""


class OllamaClient:
    """Cliente para la API REST de Ollama.

    Args:
        host: URL del servidor Ollama.
        model: Nombre del modelo a utilizar.
        temperature: Temperatura de muestreo. Para generación de comandos
            interesa un valor bajo (más determinista).
    """

    def __init__(
        self,
        host: str,
        model: str,
        temperature: float = 0.1,
    ) -> None:
        self.host = host
        self.model = model
        self.temperature = temperature
        self._client = ollama.Client(host=host)

    # ─── Health check ────────────────────────────────────────
    def health_check(self) -> str:
        """Verifica que el servicio Ollama está disponible.

        Returns:
            La respuesta del modelo a un prompt mínimo.

        Raises:
            OllamaConnectionError: Si no se puede contactar con Ollama.
        """
        try:
            response = self._client.generate(
                model=self.model,
                prompt="Responde con una sola palabra: OK",
                options={"num_predict": 10},
            )
        except ConnectionError as e:
            raise OllamaConnectionError(
                f"No se puede conectar con Ollama en {self.host}: {e}"
            ) from e
        except ResponseError as e:
            raise OllamaConnectionError(
                f"Error del modelo '{self.model}': {e}. "
                "¿Has descargado el modelo con 'make pull-model'?"
            ) from e
        except Exception as e:  # noqa: BLE001
            raise OllamaConnectionError(f"Error inesperado: {e}") from e

        return response.get("response", "").strip()

    # ─── Generación de comando ───────────────────────────────
    def generate_command(self, user_instruction: str) -> str:
        """Genera un comando Nmap a partir de una instrucción en lenguaje natural.

        Args:
            user_instruction: Instrucción del usuario.

        Returns:
            La respuesta del modelo, ya recortada. Puede ser un comando Nmap
            válido, la cadena ``INVALID`` si el modelo no ha podido inferir
            una intención legítima, o cualquier otra salida que el validador
            posterior se encargará de rechazar.

        Raises:
            OllamaGenerationError: Si la llamada al modelo falla.
        """
        prompt = build_generation_prompt(user_instruction)

        try:
            response = self._client.generate(
                model=self.model,
                system=SYSTEM_PROMPT_GENERATE,
                prompt=prompt,
                options={
                    "temperature": self.temperature,
                    "num_predict": 200,
                    # Detener la generación al primer salto de línea para
                    # forzar respuestas de una sola línea.
                    "stop": ["\n"],
                },
            )
        except (ConnectionError, ResponseError) as e:
            raise OllamaGenerationError(
                f"Error al generar el comando: {e}"
            ) from e

        return response.get("response", "").strip()
