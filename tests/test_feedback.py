"""Tests del bucle de feedback (Iteración 8)."""

from __future__ import annotations

import json
from pathlib import Path

from nmap_assistant.feedback import (
    CorrectionExample,
    FeedbackStore,
    build_fewshot_block,
)


# ─── Almacén en memoria ──────────────────────────────────────
class TestFeedbackStoreMemory:
    def test_empty_by_default(self) -> None:
        store = FeedbackStore()
        assert store.latest_examples() == []
        assert store.stats()["corrections"] == 0
        assert store.stats()["negative_signals"] == 0

    def test_add_correction(self) -> None:
        store = FeedbackStore()
        store.add_correction("escanea localhost", "nmap -sT 127.0.0.1")
        examples = store.latest_examples()
        assert len(examples) == 1
        assert examples[0].instruction == "escanea localhost"
        assert examples[0].command == "nmap -sT 127.0.0.1"

    def test_mark_bad(self) -> None:
        store = FeedbackStore()
        store.mark_bad()
        store.mark_bad()
        assert store.stats()["negative_signals"] == 2

    def test_latest_examples_cap(self) -> None:
        store = FeedbackStore(max_examples_in_prompt=2)
        store.add_correction("a", "cmd a")
        store.add_correction("b", "cmd b")
        store.add_correction("c", "cmd c")
        store.add_correction("d", "cmd d")
        latest = store.latest_examples()
        assert len(latest) == 2
        # Los más recientes
        assert latest[0].instruction == "c"
        assert latest[1].instruction == "d"

    def test_latest_examples_with_explicit_limit(self) -> None:
        store = FeedbackStore(max_examples_in_prompt=3)
        for i in range(5):
            store.add_correction(f"inst{i}", f"cmd{i}")
        latest = store.latest_examples(limit=1)
        assert len(latest) == 1
        assert latest[0].instruction == "inst4"

    def test_clear(self) -> None:
        store = FeedbackStore()
        store.add_correction("x", "y")
        store.mark_bad()
        store.clear()
        assert store.latest_examples() == []
        assert store.stats()["negative_signals"] == 0


# ─── Persistencia ────────────────────────────────────────────
class TestFeedbackPersistence:
    def test_correction_persists(self, tmp_path: Path) -> None:
        path = tmp_path / "feedback.json"
        store1 = FeedbackStore(persistence_path=path)
        store1.add_correction("escanea localhost", "nmap -sT 127.0.0.1")
        store1.mark_bad()

        store2 = FeedbackStore(persistence_path=path)
        assert len(store2.latest_examples()) == 1
        assert store2.latest_examples()[0].command == "nmap -sT 127.0.0.1"
        assert store2.stats()["negative_signals"] == 1

    def test_persistence_file_is_json(self, tmp_path: Path) -> None:
        path = tmp_path / "feedback.json"
        store = FeedbackStore(persistence_path=path)
        store.add_correction("x", "y")
        # El fichero debe ser JSON válido
        data = json.loads(path.read_text())
        assert "corrections" in data
        assert isinstance(data["corrections"], list)


# ─── Bloque few-shot ─────────────────────────────────────────
class TestFewshotBlock:
    def test_empty_list_returns_empty(self) -> None:
        assert build_fewshot_block([]) == ""

    def test_examples_appear_in_block(self) -> None:
        from datetime import datetime, timezone

        examples = [
            CorrectionExample(
                instruction="escanea localhost",
                command="nmap -sT 127.0.0.1",
                timestamp=datetime.now(timezone.utc),
            ),
            CorrectionExample(
                instruction="detecta el SO de 10.0.0.1",
                command="nmap -O 10.0.0.1",
                timestamp=datetime.now(timezone.utc),
            ),
        ]
        block = build_fewshot_block(examples)
        assert "<user_corrections>" in block
        assert "</user_corrections>" in block
        assert "escanea localhost" in block
        assert "nmap -sT 127.0.0.1" in block
        assert "detecta el SO de 10.0.0.1" in block

    def test_quotes_in_command_escaped(self) -> None:
        from datetime import datetime, timezone

        examples = [
            CorrectionExample(
                instruction='busca por "literal" en banner',
                command='nmap --script banner 192.168.1.1',
                timestamp=datetime.now(timezone.utc),
            )
        ]
        block = build_fewshot_block(examples)
        # Las comillas dobles dentro de atributos deben escaparse
        assert "&quot;" in block
        # No debe romper el formato XML
        assert block.count('"') % 2 == 0
