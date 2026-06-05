"""Tests de la confirmación de objetivos por dominio en la CLI interactiva.

Cubren la resolución DNS *best-effort* que refuerza el aviso de confirmación
para hostnames sin resolver, sin que dicha resolución intervenga en la
decisión de aceptar o rechazar el comando (esa la toma el validador sin red).
"""

from __future__ import annotations

import socket

import pytest

from nmap_assistant.cli import interactive
from nmap_assistant.cli.interactive import InteractiveCLI
from nmap_assistant.validator import RiskLevel, ValidationResult
from nmap_assistant.validator.targets import TargetClassification


def _addrinfo(ip: str) -> list:
    """Construye una respuesta mínima al estilo de socket.getaddrinfo."""
    return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, 0))]


# ─── Resolución best-effort ───────────────────────────────────
class TestResolveHostnamePublicity:
    def test_public_ip(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(
            interactive.socket, "getaddrinfo", lambda *a, **k: _addrinfo("93.184.216.34")
        )
        assert InteractiveCLI._resolve_hostname_publicity("ejemplo.com") == "public"

    def test_private_ip(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(
            interactive.socket, "getaddrinfo", lambda *a, **k: _addrinfo("192.168.1.10")
        )
        assert InteractiveCLI._resolve_hostname_publicity("nas.lan") == "private"

    def test_resolution_failure(self, monkeypatch: pytest.MonkeyPatch) -> None:
        def _boom(*a, **k):
            raise socket.gaierror("no resuelve")

        monkeypatch.setattr(interactive.socket, "getaddrinfo", _boom)
        assert InteractiveCLI._resolve_hostname_publicity("inexistente.invalid") is None


# ─── Escalado del aviso en la confirmación ────────────────────
def _validation_with_hostname(host: str = "google.es") -> ValidationResult:
    target = TargetClassification(raw=host, is_valid_target=True)  # is_public=None
    return ValidationResult(
        is_valid=True,
        command=f"nmap {host}",
        argv=["nmap", host],
        flags=[],
        targets=[target],
        risk_level=RiskLevel.LOW,
    )


class TestConfirmExecutionEscalation:
    def _make_cli(self) -> InteractiveCLI:
        cli = object.__new__(InteractiveCLI)
        cli._console = interactive.Console()
        return cli

    def _capture_prompt(self, monkeypatch: pytest.MonkeyPatch) -> dict:
        captured: dict = {}

        def _fake_ask(prompt: str, *a, **k) -> bool:
            captured["prompt"] = prompt
            return True

        monkeypatch.setattr(interactive.Confirm, "ask", staticmethod(_fake_ask))
        return captured

    def test_domain_resolving_public_asks_authorization(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(
            InteractiveCLI, "_resolve_hostname_publicity", staticmethod(lambda h: "public")
        )
        captured = self._capture_prompt(monkeypatch)
        cli = self._make_cli()

        assert cli._confirm_execution(_validation_with_hostname()) is True
        assert "autorización" in captured["prompt"].lower()

    def test_domain_resolving_private_normal_prompt(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(
            InteractiveCLI, "_resolve_hostname_publicity", staticmethod(lambda h: "private")
        )
        captured = self._capture_prompt(monkeypatch)
        cli = self._make_cli()

        assert cli._confirm_execution(_validation_with_hostname()) is True
        assert captured["prompt"] == "¿Ejecutar este comando?"

    def test_domain_unresolved_normal_prompt(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(
            InteractiveCLI, "_resolve_hostname_publicity", staticmethod(lambda h: None)
        )
        captured = self._capture_prompt(monkeypatch)
        cli = self._make_cli()

        assert cli._confirm_execution(_validation_with_hostname()) is True
        assert captured["prompt"] == "¿Ejecutar este comando?"
