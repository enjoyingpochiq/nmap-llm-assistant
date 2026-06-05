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
    """Cliente HTTP minimalista para la API de embeddings de Ollama.

    Usa el endpoint moderno ``/api/embed`` (Ollama >= 0.2) y cae al
    legado ``/api/embeddings`` si el servidor devuelve 404 (algunos
    builds antiguos sólo exponen el antiguo, y algunos modelos
    recientes -- p.\\ ej.\\ mxbai-embed-large -- sólo responden al
    nuevo).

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

    def _post(self, path: str, payload: dict) -> httpx.Response:
        return httpx.post(
            f"{self.host}{path}",
            json=payload,
            timeout=self.timeout,
        )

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

        # Endpoint moderno: /api/embed con clave "input" y respuesta
        # {"embeddings": [[...]]}.
        modern_payload = {
            "model": self.model,
            "input": text,
            "keep_alive": self.keep_alive,
        }
        try:
            response = self._post("/api/embed", modern_payload)
            if response.status_code == 404:
                # Fallback al endpoint legado.
                legacy_payload = {
                    "model": self.model,
                    "prompt": text,
                    "keep_alive": self.keep_alive,
                }
                response = self._post("/api/embeddings", legacy_payload)
            response.raise_for_status()
        except httpx.HTTPError as e:
            raise EmbeddingsError(f"Error de red al obtener embeddings: {e}") from e

        try:
            data = response.json()
        except ValueError as e:
            raise EmbeddingsError(f"Respuesta no JSON: {e}") from e

        # Modern: {"embeddings": [[...]]}. Legacy: {"embedding": [...]}.
        vector: list | None = None
        if isinstance(data.get("embeddings"), list) and data["embeddings"]:
            first = data["embeddings"][0]
            if isinstance(first, list):
                vector = first
        if vector is None and isinstance(data.get("embedding"), list):
            vector = data["embedding"]

        if not vector:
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

        Aunque ``/api/embed`` admite enviar varios textos en una sola
        petición, mantenemos el bucle secuencial por simplicidad y
        compatibilidad con el endpoint legado. En GPU el coste por
        embedding es bajo (50-200 ms), así que un batch de 20-30
        instrucciones se procesa en pocos segundos.
        """
        return [self.embed(t) for t in texts]
