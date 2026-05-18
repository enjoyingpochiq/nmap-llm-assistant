"""Cliente para la API de embeddings de Ollama.

Sólo se utiliza en perfil ``gpu_accelerated``. El modelo de embeddings
(por defecto ``nomic-embed-text``) se carga en VRAM aparte del modelo
de generación, lo que en una GPU con suficiente VRAM (>=12 GB) no
penaliza la velocidad de inferencia.

En CPU, la generación de embeddings introduce latencia significativa
(varios segundos por consulta), lo que neutraliza el beneficio de la
caché semántica. Por eso este módulo sólo se activa en GPU.
"""

from __future__ import annotations

import logging

import httpx

from nmap_assistant.telemetry import get_collector

logger = logging.getLogger(__name__)


class EmbeddingsError(Exception):
    """Error al obtener embeddings del servidor Ollama."""


class OllamaEmbeddingsClient:
    """Cliente HTTP minimalista para ``/api/embeddings`` de Ollama.

    Args:
        host: URL base del servidor Ollama.
        model: Identificador del modelo de embeddings.
        timeout: Tiempo máximo por petición (segundos).
        keep_alive: Tiempo que el modelo permanece cargado en VRAM
            entre peticiones (formato de Ollama: "10m", "1h", "0").
    """

    def __init__(
        self,
        host: str,
        model: str,
        timeout: float = 30.0,
        keep_alive: str = "10m",
    ) -> None:
        self.host = host.rstrip("/")
        self.model = model
        self.timeout = timeout
        self.keep_alive = keep_alive

    def embed(self, text: str) -> list[float]:
        """Calcula el embedding de un texto.

        Returns:
            Vector de floats. La dimensión depende del modelo
            (768 para nomic-embed-text).

        Raises:
            EmbeddingsError: Si la petición falla o la respuesta no
                contiene un embedding válido.
        """
        if not text or not text.strip():
            raise EmbeddingsError("Texto vacío; no se puede generar embedding.")

        payload = {
            "model": self.model,
            "prompt": text,
            "keep_alive": self.keep_alive,
        }
        try:
            response = httpx.post(
                f"{self.host}/api/embeddings",
                json=payload,
                timeout=self.timeout,
            )
            response.raise_for_status()
        except httpx.HTTPError as e:
            raise EmbeddingsError(f"Error de red al obtener embeddings: {e}") from e

        try:
            data = response.json()
        except ValueError as e:
            raise EmbeddingsError(f"Respuesta no JSON: {e}") from e

        vector = data.get("embedding")
        if not isinstance(vector, list) or not vector:
            raise EmbeddingsError(
                "El servidor no devolvió un embedding válido."
            )
        try:
            result = [float(x) for x in vector]
        except (TypeError, ValueError) as e:
            raise EmbeddingsError(f"Embedding con elementos no numéricos: {e}") from e

        # Telemetría: contamos la inferencia de embedding. Ollama no
        # devuelve eval counts para embeddings, así que usamos la
        # longitud del texto de entrada como proxy aproximado.
        try:
            get_collector().record_inference(
                operation="embed",
                prompt_tokens=len(text.split()),
                completion_tokens=0,
                total_duration_ns=0,
            )
        except Exception:  # noqa: BLE001
            pass

        return result

    def embed_batch(self, texts: list[str]) -> list[list[float]]:
        """Calcula embeddings para una lista de textos.

        Ollama no expone batch nativo en /api/embeddings, así que las
        peticiones se hacen secuencialmente. En GPU el coste por
        embedding es bajo (50-200 ms), así que un batch de 20-30
        instrucciones se procesa en pocos segundos.
        """
        return [self.embed(t) for t in texts]
