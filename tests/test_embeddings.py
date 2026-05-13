"""Tests del cliente de embeddings de Ollama."""

from __future__ import annotations

from unittest.mock import MagicMock, patch

import httpx
import pytest

from nmap_assistant.llm import EmbeddingsError, OllamaEmbeddingsClient


class TestOllamaEmbeddingsClient:
    def test_returns_vector_on_success(self) -> None:
        client = OllamaEmbeddingsClient(
            host="http://localhost:11434",
            model="nomic-embed-text",
        )
        fake_response = MagicMock()
        fake_response.json.return_value = {"embedding": [0.1, 0.2, 0.3, 0.4]}
        fake_response.raise_for_status = MagicMock()

        with patch("httpx.post", return_value=fake_response):
            vec = client.embed("escanea localhost")

        assert vec == [0.1, 0.2, 0.3, 0.4]

    def test_empty_text_raises(self) -> None:
        client = OllamaEmbeddingsClient(host="http://localhost:11434", model="x")
        with pytest.raises(EmbeddingsError, match="vacío"):
            client.embed("")
        with pytest.raises(EmbeddingsError, match="vacío"):
            client.embed("   ")

    def test_http_error_raises(self) -> None:
        client = OllamaEmbeddingsClient(host="http://localhost:11434", model="x")
        with patch(
            "httpx.post",
            side_effect=httpx.RequestError("connection refused"),
        ):
            with pytest.raises(EmbeddingsError, match="red"):
                client.embed("escanea localhost")

    def test_invalid_json_raises(self) -> None:
        client = OllamaEmbeddingsClient(host="http://localhost:11434", model="x")
        fake_response = MagicMock()
        fake_response.json.side_effect = ValueError("not json")
        fake_response.raise_for_status = MagicMock()

        with patch("httpx.post", return_value=fake_response):
            with pytest.raises(EmbeddingsError, match="JSON"):
                client.embed("x")

    def test_missing_embedding_field_raises(self) -> None:
        client = OllamaEmbeddingsClient(host="http://localhost:11434", model="x")
        fake_response = MagicMock()
        fake_response.json.return_value = {"otro_campo": []}
        fake_response.raise_for_status = MagicMock()

        with patch("httpx.post", return_value=fake_response):
            with pytest.raises(EmbeddingsError, match="válido"):
                client.embed("x")

    def test_non_numeric_elements_raise(self) -> None:
        client = OllamaEmbeddingsClient(host="http://localhost:11434", model="x")
        fake_response = MagicMock()
        fake_response.json.return_value = {"embedding": [0.1, "abc", 0.3]}
        fake_response.raise_for_status = MagicMock()

        with patch("httpx.post", return_value=fake_response):
            with pytest.raises(EmbeddingsError, match="numéricos"):
                client.embed("x")

    def test_embed_batch(self) -> None:
        client = OllamaEmbeddingsClient(host="http://localhost:11434", model="x")
        fake_response = MagicMock()
        fake_response.json.return_value = {"embedding": [0.5, 0.5]}
        fake_response.raise_for_status = MagicMock()

        with patch("httpx.post", return_value=fake_response):
            vecs = client.embed_batch(["a", "b", "c"])

        assert len(vecs) == 3
        assert all(v == [0.5, 0.5] for v in vecs)
