"""Smoke tests básicos para la iteración 1.

Verifican que el paquete se importa correctamente y que los módulos
previstos están presentes, aunque aún no estén implementados.
"""

from __future__ import annotations

import importlib


def test_package_imports() -> None:
    """El paquete principal se importa sin errores."""
    import nmap_assistant

    assert nmap_assistant.__version__ == "0.1.0"


def test_all_submodules_exist() -> None:
    """Todos los submódulos previstos pueden importarse."""
    submodules = [
        "nmap_assistant.cli",
        "nmap_assistant.orchestrator",
        "nmap_assistant.llm",
        "nmap_assistant.validator",
        "nmap_assistant.executor",
        "nmap_assistant.history",
        "nmap_assistant.export",
        "nmap_assistant.config",
    ]
    for name in submodules:
        importlib.import_module(name)


def test_llm_client_exported() -> None:
    """El cliente de Ollama está disponible desde el módulo llm."""
    from nmap_assistant.llm import OllamaClient, OllamaConnectionError

    assert OllamaClient is not None
    assert OllamaConnectionError is not None
