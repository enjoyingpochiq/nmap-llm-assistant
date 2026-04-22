"""Cliente mínimo para la API de Ollama.

En esta primera iteración sólo implementa un health check. En iteraciones
posteriores se ampliará con métodos para generación de comandos e
interpretación de resultados.
"""

from __future__ import annotations

import ollama
from ollama import ResponseError


class OllamaConnectionError(Exception):
    """Error al comunicarse con el servicio Ollama."""


class OllamaClient:
    """Cliente para la API REST de Ollama.

    Args:
        host: URL del servidor Ollama (por defecto, el configurado en el
            entorno mediante OLLAMA_HOST).
        model: Nombre del modelo a utilizar (por defecto, llama3:8b).
    """

    def __init__(self, host: str, model: str) -> None:
        self.host = host
        self.model = model
        self._client = ollama.Client(host=host)

    def health_check(self) -> str:
        """Verifica que el servicio Ollama está disponible y responde.

        Envía un prompt mínimo al modelo para confirmar que tanto la conexión
        como la inferencia funcionan correctamente.

        Returns:
            La respuesta del modelo al prompt de verificación.

        Raises:
            OllamaConnectionError: Si no se puede contactar con Ollama o si el
                modelo no está disponible.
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
        except Exception as e:  # noqa: BLE001 — fallback genérico en health check
            raise OllamaConnectionError(f"Error inesperado: {e}") from e

        return response.get("response", "").strip()
