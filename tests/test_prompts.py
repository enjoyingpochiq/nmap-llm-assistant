"""Tests para la construcción de prompts."""

from __future__ import annotations

from nmap_assistant.llm.prompts import (
    SYSTEM_PROMPT_GENERATE,
    build_generation_prompt,
)


class TestSystemPrompt:
    """El system prompt debe contener las directivas de seguridad clave."""

    def test_mentions_nmap_only_role(self) -> None:
        assert "Nmap" in SYSTEM_PROMPT_GENERATE

    def test_forbids_shell_operators(self) -> None:
        # Debe mencionar al menos algunos operadores de shell prohibidos.
        assert "&&" in SYSTEM_PROMPT_GENERATE
        assert ";" in SYSTEM_PROMPT_GENERATE

    def test_defines_invalid_marker(self) -> None:
        assert "INVALID" in SYSTEM_PROMPT_GENERATE

    def test_treats_user_input_as_untrusted(self) -> None:
        assert "UNTRUSTED" in SYSTEM_PROMPT_GENERATE.upper()


class TestGenerationPrompt:
    """El prompt de generación debe envolver la instrucción del usuario."""

    def test_wraps_instruction_in_tags(self) -> None:
        prompt = build_generation_prompt("scan port 80 on 192.168.1.1")
        assert "<user_instruction>" in prompt
        assert "</user_instruction>" in prompt
        assert "scan port 80 on 192.168.1.1" in prompt

    def test_strips_leading_trailing_whitespace(self) -> None:
        prompt = build_generation_prompt("   scan host 1.2.3.4  \n")
        assert "scan host 1.2.3.4" in prompt
        # No debe haber espacios extra dentro de las etiquetas.
        assert "<user_instruction>\nscan host 1.2.3.4\n</user_instruction>" in prompt

    def test_handles_multiline_instruction(self) -> None:
        instruction = "scan host 1.2.3.4\nand also detect OS"
        prompt = build_generation_prompt(instruction)
        assert instruction in prompt
