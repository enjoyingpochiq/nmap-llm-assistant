"""Tests para la construcción de prompts."""

from __future__ import annotations

from nmap_assistant.llm.prompts import (
    SYSTEM_PROMPT_GENERATE,
    SYSTEM_PROMPT_INTERPRET,
    build_generation_prompt,
    build_interpretation_prompt,
    build_regeneration_prompt,
)


class TestSystemPromptGenerate:
    def test_mentions_nmap_only_role(self) -> None:
        assert "Nmap" in SYSTEM_PROMPT_GENERATE

    def test_forbids_shell_operators(self) -> None:
        assert "&&" in SYSTEM_PROMPT_GENERATE
        assert ";" in SYSTEM_PROMPT_GENERATE

    def test_defines_invalid_marker(self) -> None:
        assert "INVALID" in SYSTEM_PROMPT_GENERATE


class TestSystemPromptInterpret:
    def test_mandates_json_format(self) -> None:
        assert "JSON" in SYSTEM_PROMPT_INTERPRET

    def test_describes_severity_levels(self) -> None:
        for level in ["info", "low", "medium", "high"]:
            assert level in SYSTEM_PROMPT_INTERPRET

    def test_treats_nmap_output_as_untrusted(self) -> None:
        assert "UNTRUSTED" in SYSTEM_PROMPT_INTERPRET.upper()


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

    def test_allows_invalid_fallback(self) -> None:
        prompt = build_regeneration_prompt("a", "b", "c")
        assert "INVALID" in prompt


class TestInterpretationPrompt:
    def test_includes_instruction_command_and_output(self) -> None:
        prompt = build_interpretation_prompt(
            user_instruction="scan 192.168.1.1",
            command="nmap 192.168.1.1",
            nmap_output="22/tcp open ssh",
        )
        assert "<user_instruction>" in prompt
        assert "<command_executed>" in prompt
        assert "<nmap_output>" in prompt
        assert "22/tcp" in prompt
        assert "192.168.1.1" in prompt
