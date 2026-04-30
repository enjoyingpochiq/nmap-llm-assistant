"""Tests para la construcción de prompts."""

from __future__ import annotations

from nmap_assistant.llm.prompts import (
    SYSTEM_PROMPT_GENERATE,
    build_generation_prompt,
    build_regeneration_prompt,
)


class TestSystemPrompt:
    def test_mentions_nmap_only_role(self) -> None:
        assert "Nmap" in SYSTEM_PROMPT_GENERATE

    def test_forbids_shell_operators(self) -> None:
        assert "&&" in SYSTEM_PROMPT_GENERATE
        assert ";" in SYSTEM_PROMPT_GENERATE

    def test_defines_invalid_marker(self) -> None:
        assert "INVALID" in SYSTEM_PROMPT_GENERATE


class TestGenerationPrompt:
    def test_wraps_instruction_in_tags(self) -> None:
        prompt = build_generation_prompt("scan port 80 on 192.168.1.1")
        assert "<user_instruction>" in prompt
        assert "</user_instruction>" in prompt
        assert "scan port 80 on 192.168.1.1" in prompt


class TestRegenerationPrompt:
    def test_includes_all_three_pieces(self) -> None:
        prompt = build_regeneration_prompt(
            user_instruction="scan host x",
            rejected_command="nmap -D 1.1.1.1 192.168.1.1",
            rejection_reason="The flag '-D' is not in the whitelist.",
        )
        assert "<user_instruction>" in prompt
        assert "<previous_attempt>" in prompt
        assert "<rejection_reason>" in prompt
        assert "scan host x" in prompt
        assert "-D" in prompt
        assert "whitelist" in prompt

    def test_instructs_to_correct(self) -> None:
        prompt = build_regeneration_prompt("a", "b", "c")
        assert "corrected" in prompt.lower() or "correct" in prompt.lower()

    def test_allows_invalid_fallback(self) -> None:
        prompt = build_regeneration_prompt("a", "b", "c")
        assert "INVALID" in prompt
