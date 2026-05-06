"""Tests de la sanitización de salida de Nmap antes de pasarla al LLM."""

from __future__ import annotations

from nmap_assistant.llm.prompts import sanitize_nmap_output_for_llm


SAMPLE_WITH_FINGERPRINT = """\
Starting Nmap 7.95 ( https://nmap.org ) at 2026-05-05 14:21 UTC
Nmap scan report for localhost (127.0.0.1)
Host is up (0.000025s latency).

PORT      STATE SERVICE    VERSION
3749/tcp  open  http       Node.js Express framework
8080/tcp  open  http-proxy
11434/tcp open  http       Golang net/http server
3 services unrecognized despite returning data. If you know the service/version, please submit the following fingerprints at https://nmap.org/cgi-bin/submit.cgi?new-service :
==============NEXT SERVICE FINGERPRINT (SUBMIT INDIVIDUALLY)==============
SF-Port8080-TCP:V=7.95%I=7%D=5/5%Time=69F9FCD4%P=x86_64-pc-linux-gnu%r(Get
SF:Request,64B,"HTTP/1\\.1\\x20200\\x20OK\\r\\nConnection:\\x20close\\r\\nCache-co
SF:ntrol:\\x20no-cache,\\x20no-store\\r\\nPragma:\\x20no-cache\\r\\nX-Frame-Optio
==============NEXT SERVICE FINGERPRINT (SUBMIT INDIVIDUALLY)==============
SF-Port11434-TCP:V=7.95%I=7%D=5/5%Time=69F9FCD4%P=x86_64-pc-linux-gnu%r(Ge
SF:nericLines,67,"HTTP/1\\.1\\x20400\\x20Bad\\x20Request

Service detection performed. Please report any incorrect results at https://nmap.org/submit/ .
Nmap done: 1 IP address (1 host up) scanned in 142.45 seconds
"""

SAMPLE_CLEAN = """\
Starting Nmap 7.95 ( https://nmap.org ) at 2026-05-05 14:21 UTC
Nmap scan report for localhost (127.0.0.1)
Host is up (0.000025s latency).

PORT      STATE SERVICE
22/tcp    open  ssh
80/tcp    open  http

Nmap done: 1 IP address (1 host up) scanned in 0.5 seconds
"""


class TestFingerprintTruncation:
    def test_fingerprint_block_removed(self) -> None:
        result = sanitize_nmap_output_for_llm(SAMPLE_WITH_FINGERPRINT)
        assert "SF-Port8080-TCP" not in result
        assert "SF-Port11434-TCP" not in result
        assert "NEXT SERVICE FINGERPRINT" not in result

    def test_unrecognized_banner_removed(self) -> None:
        result = sanitize_nmap_output_for_llm(SAMPLE_WITH_FINGERPRINT)
        assert "services unrecognized" not in result.lower()

    def test_useful_content_preserved(self) -> None:
        result = sanitize_nmap_output_for_llm(SAMPLE_WITH_FINGERPRINT)
        # La tabla de puertos sigue presente
        assert "3749/tcp" in result
        assert "8080/tcp" in result
        assert "11434/tcp" in result
        assert "Node.js Express framework" in result

    def test_dramatic_size_reduction(self) -> None:
        original_size = len(SAMPLE_WITH_FINGERPRINT)
        result = sanitize_nmap_output_for_llm(SAMPLE_WITH_FINGERPRINT)
        # La salida resultante debe ser mucho más corta
        assert len(result) < original_size / 2


class TestCleanOutputUnchanged:
    """Una salida limpia no debe sufrir transformaciones significativas."""

    def test_clean_output_preserves_ports(self) -> None:
        result = sanitize_nmap_output_for_llm(SAMPLE_CLEAN)
        assert "22/tcp" in result
        assert "80/tcp" in result
        assert "ssh" in result
        assert "http" in result

    def test_empty_input_returns_empty(self) -> None:
        assert sanitize_nmap_output_for_llm("") == ""


class TestAbsoluteCap:
    """Tope absoluto para salidas masivas sin fingerprints."""

    def test_long_output_truncated(self) -> None:
        # 8 KB de contenido sin marcas de fingerprint
        huge = "Starting Nmap\nNmap scan report for 1.2.3.4\nHost is up\n" + ("X" * 8000)
        result = sanitize_nmap_output_for_llm(huge)
        # El cap está en 4000 + el sufijo
        assert len(result) < 4500
        assert "truncada" in result
