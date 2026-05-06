"""Tests del constructor de contexto conversacional."""

from __future__ import annotations

from nmap_assistant.history import EntryStatus, HistoryEntry, SessionHistory
from nmap_assistant.llm import ContextBuilder


def _make_history(n: int) -> SessionHistory:
    h = SessionHistory()
    for i in range(n):
        h.add(
            HistoryEntry.now(
                instruction=f"escaneo {i}",
                status=EntryStatus.EXECUTED,
                command=f"nmap 192.168.1.{i}",
                summary=f"Resumen del escaneo {i}.",
            )
        )
    return h


class TestEmptyHistory:
    def test_empty_history_returns_empty_string(self) -> None:
        builder = ContextBuilder()
        assert builder.build(SessionHistory()) == ""

    def test_only_rejected_entries_returns_empty(self) -> None:
        h = SessionHistory()
        h.add(HistoryEntry.now("x", EntryStatus.REJECTED_BY_VALIDATOR))
        h.add(HistoryEntry.now("y", EntryStatus.REJECTED_BY_USER))
        builder = ContextBuilder()
        assert builder.build(h) == ""


class TestSmallHistory:
    """Cuando hay pocos turnos, todos van como 'recientes'."""

    def test_two_turns_both_literal(self) -> None:
        h = _make_history(2)
        builder = ContextBuilder(recent_turns=3)
        ctx = builder.build(h)
        assert "<conversation_history>" in ctx
        assert "<turn index=\"1\">" in ctx
        assert "<turn index=\"2\">" in ctx
        assert "<earlier_turns_summary>" not in ctx
        assert "escaneo 0" in ctx
        assert "escaneo 1" in ctx


class TestLargeHistory:
    """Cuando hay muchos turnos, los antiguos se comprimen."""

    def test_old_turns_summarized(self) -> None:
        h = _make_history(7)
        builder = ContextBuilder(recent_turns=3)
        ctx = builder.build(h)
        # Los 3 más recientes (índices 5, 6, 7) deben aparecer literales
        assert "<turn index=\"5\">" in ctx
        assert "<turn index=\"6\">" in ctx
        assert "<turn index=\"7\">" in ctx
        # Los antiguos van comprimidos
        assert "<earlier_turns_summary>" in ctx
        assert "escaneo 0" in ctx  # presente en el resumen


class TestTokenBudget:
    """Cuando el contexto excede el presupuesto, se recortan turnos antiguos."""

    def test_huge_summary_triggers_truncation(self) -> None:
        h = SessionHistory()
        # Generamos summaries muy largos para forzar truncamiento.
        for i in range(20):
            h.add(
                HistoryEntry.now(
                    instruction=f"x{i}",
                    status=EntryStatus.EXECUTED,
                    command=f"nmap {i}",
                    summary="X" * 1000,  # 1000 caracteres por entrada
                )
            )
        builder = ContextBuilder(token_budget=200, recent_turns=2)
        ctx = builder.build(h)
        # Los dos turnos más recientes (instrucciones x18 y x19) deben
        # seguir presentes en cualquier circunstancia.
        assert "x18" in ctx
        assert "x19" in ctx
        # No debería entrar en bucle: hay como mucho 2 turnos literales.
        assert ctx.count("<turn") <= 2


class TestExcludesRejected:
    """Sólo los escaneos ejecutados aportan al contexto."""

    def test_rejected_excluded(self) -> None:
        h = SessionHistory()
        h.add(HistoryEntry.now("x", EntryStatus.EXECUTED, "nmap x", summary="A"))
        h.add(HistoryEntry.now("y", EntryStatus.REJECTED_BY_VALIDATOR, summary="B"))
        h.add(HistoryEntry.now("z", EntryStatus.EXECUTED, "nmap z", summary="C"))
        builder = ContextBuilder()
        ctx = builder.build(h)
        assert "nmap x" in ctx
        assert "nmap z" in ctx
        # 'B' no debería aparecer (era de un rechazado)
        assert "summary>B</summary" not in ctx


class TestStructuredDiscoveredData:
    """El contexto enriquecido incluye puertos y hosts descubiertos."""

    def test_discovered_ports_in_context(self) -> None:
        h = SessionHistory()
        h.add(
            HistoryEntry.now(
                instruction="escanea localhost",
                status=EntryStatus.EXECUTED,
                command="nmap -p- 127.0.0.1",
                discovered=[
                    {
                        "address": "127.0.0.1",
                        "hostname": "localhost",
                        "ports": [
                            {
                                "number": 5355,
                                "protocol": "tcp",
                                "state": "open",
                                "service": "llmnr",
                                "version": "",
                            },
                            {
                                "number": 11434,
                                "protocol": "tcp",
                                "state": "open",
                                "service": "unknown",
                                "version": "",
                            },
                        ],
                    }
                ],
            )
        )
        ctx = ContextBuilder().build(h)

        # El bloque <discovered> debe estar presente y contener los
        # números de puerto reales.
        assert "<discovered>" in ctx
        assert 'address="127.0.0.1"' in ctx
        assert 'number="5355"' in ctx
        assert 'number="11434"' in ctx
        assert 'service="llmnr"' in ctx

    def test_script_output_in_context(self) -> None:
        h = SessionHistory()
        h.add(
            HistoryEntry.now(
                instruction="enumera SMB",
                status=EntryStatus.EXECUTED,
                command="nmap --script smb-enum-users 192.168.1.10",
                script_output=(
                    "smb-enum-users:\n"
                    "  DOMAIN\\jdoe (RID: 1001)\n"
                    "  DOMAIN\\jsmith (RID: 1002)"
                ),
            )
        )
        ctx = ContextBuilder().build(h)
        assert "<script_findings>" in ctx
        assert "jdoe" in ctx
        assert "jsmith" in ctx

    def test_credentials_in_script_output_redacted(self) -> None:
        h = SessionHistory()
        h.add(
            HistoryEntry.now(
                instruction="x",
                status=EntryStatus.EXECUTED,
                command="nmap --script ssh-brute 1.1.1.1",
                script_output="login: admin password=hunter2 status: failed",
            )
        )
        ctx = ContextBuilder().build(h)
        # La credencial NO debe aparecer en el contexto que se manda al LLM.
        assert "hunter2" not in ctx
        assert "[REDACTED]" in ctx
