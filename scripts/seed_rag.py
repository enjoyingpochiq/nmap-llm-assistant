#!/usr/bin/env python3
"""Carga el corpus semilla en el índice vectorial del RAG.

Lee un fichero JSONL de pares ``{"instruction", "command"}``, etiqueta
cada uno automáticamente (tier default/extended y requisitos de
flags/categorías NSE mediante el validador) y los indexa en ChromaDB.

Requiere Ollama operativo con el modelo de embeddings (``nomic-embed-text``)
y el perfil ``gpu_accelerated`` activo, ya que el RAG solo opera en GPU.

Uso:
    NMAP_ASSISTANT_PROFILE=gpu_accelerated python scripts/seed_rag.py
    python scripts/seed_rag.py --dataset datasets/rag_seed.jsonl --clear
"""

from __future__ import annotations

import argparse
import os
from collections import Counter
from pathlib import Path

from nmap_assistant.config import load_config
from nmap_assistant.llm.embeddings import OllamaEmbeddingsClient
from nmap_assistant.rag import SemanticIndex
from nmap_assistant.rag.seed import (
    classify_requirements,
    default_seed_path,
    load_seed_corpus,
)


def main() -> int:
    parser = argparse.ArgumentParser(description="Siembra el corpus del RAG.")
    parser.add_argument(
        "--dataset", default=None,
        help="Ruta al fichero JSONL del corpus semilla "
             "(por defecto, datasets/rag_seed.jsonl del repositorio).",
    )
    parser.add_argument(
        "--clear", action="store_true",
        help="Vacía el índice antes de sembrar.",
    )
    parser.add_argument(
        "--only-if-empty", action="store_true",
        help="No hace nada si el índice ya tiene entradas.",
    )
    args = parser.parse_args()

    config = load_config()
    host = os.environ.get("OLLAMA_HOST", "http://localhost:11434")
    state_dir = Path(os.environ.get("NMAP_ASSISTANT_STATE_DIR", "/app/state"))

    emb = OllamaEmbeddingsClient(
        host=host, model=config.embedding_model, timeout=30.0
    )
    index = SemanticIndex(
        embedding_provider=emb, persistence_dir=state_dir / "rag"
    )
    print(f"Índice RAG: backend={index.stats()['backend']}, "
          f"entradas previas={len(index)}")

    # Distribución de tiers del dataset (sin embeddings, solo validador).
    dataset_path = Path(args.dataset) if args.dataset else default_seed_path()
    if dataset_path.exists():
        tiers: Counter[str] = Counter()
        import json
        for line in dataset_path.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            try:
                cmd = json.loads(line)["command"]
            except (json.JSONDecodeError, KeyError):
                continue
            tiers[classify_requirements(cmd)[0]] += 1
        print(f"Dataset: {sum(tiers.values())} pares "
              f"(default={tiers['default']}, extended={tiers['extended']})")

    if args.clear:
        index.clear()
        print("Índice vaciado.")

    n = load_seed_corpus(index, dataset_path, only_if_empty=args.only_if_empty)
    print(f"Indexados {n} ejemplos. Total en el índice: {len(index)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
