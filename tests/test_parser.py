"""Tests del parser de salida de Nmap."""

from __future__ import annotations

from nmap_assistant.executor import parse_nmap_output


# ─── Salidas de ejemplo (extraídas de ejecuciones reales) ────
SAMPLE_BASIC = """\
Starting Nmap 7.95 ( https://nmap.org ) at 2026-05-03 10:51 UTC
Nmap scan report for localhost (127.0.0.1)
Host is up (0.0000010s latency).
Not shown: 65532 closed tcp ports (reset)
PORT      STATE SERVICE
5355/tcp  open  llmnr
11434/tcp open  unknown
34403/tcp open  unknown

Nmap done: 1 IP address (1 host up) scanned in 0.38 seconds
"""

SAMPLE_WITH_VERSION = """\
Starting Nmap 7.95 ( https://nmap.org ) at 2026-05-03 10:51 UTC
Nmap scan report for example.local (192.168.1.10)
Host is up (0.0010s latency).
PORT     STATE SERVICE  VERSION
22/tcp   open  ssh      OpenSSH 8.9p1 Ubuntu
80/tcp   open  http     Apache httpd 2.4.54
443/tcp  filtered https
3306/tcp open  mysql    MySQL 8.0.31

Nmap done: 1 IP address (1 host up) scanned in 1.5 seconds
"""

SAMPLE_WITH_HOST_SCRIPT = """\
Starting Nmap 7.95 ( https://nmap.org ) at 2026-05-03 10:51 UTC
Nmap scan report for 192.168.1.10
Host is up (0.0010s latency).
PORT    STATE SERVICE
445/tcp open  microsoft-ds

Host script results:
| smb-enum-users:
|   DOMAIN\\Administrator (RID: 500)
|     Flags: Account disabled, Normal user account
|   DOMAIN\\jdoe (RID: 1001)
|     Flags: Normal user account
|_  DOMAIN\\jsmith (RID: 1002)
|     Flags: Normal user account, Password expired

Nmap done: 1 IP address (1 host up) scanned in 0.5 seconds
"""

SAMPLE_TWO_HOSTS = """\
Starting Nmap 7.95 ( https://nmap.org ) at 2026-05-03 10:51 UTC
Nmap scan report for 10.0.0.1
Host is up (0.0010s latency).
PORT   STATE SERVICE
22/tcp open  ssh

Nmap scan report for 10.0.0.2
Host is up (0.0010s latency).
PORT   STATE SERVICE
80/tcp open  http
443/tcp open  https

Nmap done: 2 IP addresses (2 hosts up) scanned in 0.5 seconds
"""


# ─── Casos básicos ────────────────────────────────────────────
class TestBasicParsing:
    def test_empty_input(self) -> None:
        result = parse_nmap_output("")
        assert not result.had_output
        assert result.hosts == []

    def test_single_host_three_ports(self) -> None:
        result = parse_nmap_output(SAMPLE_BASIC)
        assert result.had_output
        assert len(result.hosts) == 1

        host = result.hosts[0]
        assert host.address == "127.0.0.1"
        assert host.hostname == "localhost"
        assert host.is_up
        assert len(host.ports) == 3

        port_numbers = sorted(p.number for p in host.ports)
        assert port_numbers == [5355, 11434, 34403]

        # Comprobar que los servicios se capturan
        services = {p.number: p.service for p in host.ports}
        assert services[5355] == "llmnr"
        assert services[11434] == "unknown"

    def test_versions_captured(self) -> None:
        result = parse_nmap_output(SAMPLE_WITH_VERSION)
        assert len(result.hosts) == 1
        host = result.hosts[0]

        port_22 = next(p for p in host.ports if p.number == 22)
        assert port_22.service == "ssh"
        assert "OpenSSH 8.9p1" in port_22.version

        port_3306 = next(p for p in host.ports if p.number == 3306)
        assert "MySQL" in port_3306.version

    def test_filtered_port_included(self) -> None:
        # Los puertos filtered no son cerrados; deben incluirse.
        result = parse_nmap_output(SAMPLE_WITH_VERSION)
        host = result.hosts[0]
        port_443 = next((p for p in host.ports if p.number == 443), None)
        assert port_443 is not None
        assert port_443.state == "filtered"

    def test_two_hosts_both_parsed(self) -> None:
        result = parse_nmap_output(SAMPLE_TWO_HOSTS)
        assert len(result.hosts) == 2
        addresses = {h.address for h in result.hosts}
        assert addresses == {"10.0.0.1", "10.0.0.2"}


# ─── Sección Host script results ──────────────────────────────
class TestHostScriptExtraction:
    def test_smb_enum_users_captured(self) -> None:
        result = parse_nmap_output(SAMPLE_WITH_HOST_SCRIPT)
        assert "smb-enum-users" in result.host_script_output
        assert "Administrator" in result.host_script_output
        assert "jdoe" in result.host_script_output
        assert "jsmith" in result.host_script_output

    def test_no_host_script_when_absent(self) -> None:
        result = parse_nmap_output(SAMPLE_BASIC)
        assert result.host_script_output == ""

    def test_truncation_for_long_output(self) -> None:
        long_block = (
            "Starting Nmap 7.95\n"
            "Nmap scan report for 1.2.3.4\n"
            "Host is up.\n"
            "Host script results:\n"
            "| script-x:\n"
            "|   " + ("X" * 5000) + "\n"
        )
        result = parse_nmap_output(long_block)
        # El recorte deja aproximadamente MAX_HOST_SCRIPT_CHARS + sufijo
        assert len(result.host_script_output) < 2000
        assert "truncado" in result.host_script_output


# ─── Robustez ─────────────────────────────────────────────────
class TestRobustness:
    def test_garbage_input_returns_empty(self) -> None:
        result = parse_nmap_output("esto no es salida de Nmap")
        assert not result.had_output

    def test_partial_input_only_header(self) -> None:
        partial = "Starting Nmap 7.95\nNmap scan report for 1.1.1.1\nHost is up\n"
        result = parse_nmap_output(partial)
        assert result.had_output
        assert len(result.hosts) == 1
        assert result.hosts[0].ports == []
