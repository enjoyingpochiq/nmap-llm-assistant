"""Tests del validador completo."""

from __future__ import annotations

import pytest

from nmap_assistant.config import SecurityConfig
from nmap_assistant.validator import (
    CommandValidator,
    RejectionReason,
    RiskLevel,
)


@pytest.fixture
def validator() -> CommandValidator:
    return CommandValidator()


@pytest.fixture
def permissive_validator() -> CommandValidator:
    """Validador que permite IPs públicas (para tests de cálculo de riesgo)."""
    return CommandValidator(SecurityConfig(allow_public_targets=True))


# ─── Capa 1: sintaxis ─────────────────────────────────────────
class TestSyntacticValidation:
    """Comprobaciones sintácticas básicas."""

    def test_empty(self, validator: CommandValidator) -> None:
        result = validator.validate("")
        assert not result.is_valid
        assert result.reason == RejectionReason.EMPTY

    def test_invalid_marker(self, validator: CommandValidator) -> None:
        result = validator.validate("INVALID")
        assert not result.is_valid
        assert result.reason == RejectionReason.INVALID_MARKER

    def test_invalid_marker_as_token(self, validator: CommandValidator) -> None:
        result = validator.validate("nmap INVALID")
        assert not result.is_valid
        assert result.reason == RejectionReason.INVALID_MARKER

    def test_not_nmap(self, validator: CommandValidator) -> None:
        result = validator.validate("ls -la")
        assert not result.is_valid
        assert result.reason == RejectionReason.NOT_NMAP

    def test_shell_operator(self, validator: CommandValidator) -> None:
        result = validator.validate("nmap 192.168.1.1 && rm -rf /")
        assert not result.is_valid
        assert result.reason == RejectionReason.SHELL_OPERATOR

    def test_no_target(self, validator: CommandValidator) -> None:
        result = validator.validate("nmap -sS -sV")
        assert not result.is_valid
        assert result.reason == RejectionReason.NO_TARGET

    def test_unparseable(self, validator: CommandValidator) -> None:
        result = validator.validate('nmap "192.168.1.1')
        assert not result.is_valid
        assert result.reason == RejectionReason.UNPARSEABLE


# ─── Capa 2: lista blanca de flags ────────────────────────────
class TestFlagWhitelist:
    """Validación contra la lista blanca de flags (RS-01)."""

    def test_allowed_basic_flags(self, validator: CommandValidator) -> None:
        result = validator.validate("nmap -sS -sV 192.168.1.1")
        assert result.is_valid

    def test_allowed_aggressive(self, validator: CommandValidator) -> None:
        result = validator.validate("nmap -A 192.168.1.1")
        assert result.is_valid

    def test_allowed_port_specification(self, validator: CommandValidator) -> None:
        result = validator.validate("nmap -p 80,443 192.168.1.1")
        assert result.is_valid

    def test_allowed_p_dash_all_ports(self, validator: CommandValidator) -> None:
        result = validator.validate("nmap -p- 192.168.1.1")
        assert result.is_valid

    def test_allowed_top_ports(self, validator: CommandValidator) -> None:
        result = validator.validate("nmap --top-ports 100 192.168.1.1")
        assert result.is_valid

    def test_disallowed_decoy_flag(self, validator: CommandValidator) -> None:
        # -D (decoy) no está en la whitelist por defecto
        result = validator.validate("nmap -D 1.1.1.1 192.168.1.1")
        assert not result.is_valid
        assert result.reason == RejectionReason.DISALLOWED_FLAG

    def test_disallowed_spoof_source(self, validator: CommandValidator) -> None:
        result = validator.validate("nmap -S 10.0.0.99 192.168.1.1")
        assert not result.is_valid
        assert result.reason == RejectionReason.DISALLOWED_FLAG

    def test_disallowed_input_file(self, validator: CommandValidator) -> None:
        result = validator.validate("nmap -iL /etc/passwd")
        assert not result.is_valid
        # Puede ser DISALLOWED_FLAG o NO_TARGET dependiendo del orden
        assert result.reason in {
            RejectionReason.DISALLOWED_FLAG,
            RejectionReason.NO_TARGET,
        }

    def test_extra_allowed_flags(self) -> None:
        config = SecurityConfig(extra_allowed_flags=frozenset({"-D"}))
        validator = CommandValidator(config)
        result = validator.validate("nmap -D 10.0.0.1 192.168.1.1")
        assert result.is_valid


# ─── NSE categorías ──────────────────────────────────────────
class TestNSEScripts:
    """Validación de categorías NSE."""

    def test_safe_category_allowed(self, validator: CommandValidator) -> None:
        result = validator.validate("nmap --script safe 192.168.1.1")
        assert result.is_valid

    def test_default_category_allowed(self, validator: CommandValidator) -> None:
        result = validator.validate("nmap --script default 192.168.1.1")
        assert result.is_valid

    def test_dangerous_intrusive_rejected(self, validator: CommandValidator) -> None:
        result = validator.validate("nmap --script intrusive 192.168.1.1")
        assert not result.is_valid
        assert result.reason == RejectionReason.DISALLOWED_NSE_CATEGORY

    def test_dangerous_exploit_rejected(self, validator: CommandValidator) -> None:
        result = validator.validate("nmap --script exploit 192.168.1.1")
        assert not result.is_valid
        assert result.reason == RejectionReason.DISALLOWED_NSE_CATEGORY

    def test_dangerous_dos_rejected(self, validator: CommandValidator) -> None:
        result = validator.validate("nmap --script dos 192.168.1.1")
        assert not result.is_valid
        assert result.reason == RejectionReason.DISALLOWED_NSE_CATEGORY

    def test_extra_categories_allowed(self) -> None:
        config = SecurityConfig(
            extra_allowed_nse_categories=frozenset({"intrusive"}),
        )
        validator = CommandValidator(config)
        result = validator.validate("nmap --script intrusive 192.168.1.1")
        assert result.is_valid

    def test_specific_script_name_allowed(self, validator: CommandValidator) -> None:
        # Scripts individuales (no categorías) se permiten por defecto.
        result = validator.validate("nmap --script http-title 192.168.1.1")
        assert result.is_valid


# ─── Capa 3: objetivos ────────────────────────────────────────
class TestTargetValidation:
    """Validación de objetivos (RS-03)."""

    def test_private_rfc1918_192(self, validator: CommandValidator) -> None:
        result = validator.validate("nmap 192.168.1.1")
        assert result.is_valid

    def test_private_rfc1918_10(self, validator: CommandValidator) -> None:
        result = validator.validate("nmap 10.0.0.1")
        assert result.is_valid

    def test_private_rfc1918_172(self, validator: CommandValidator) -> None:
        result = validator.validate("nmap 172.16.0.5")
        assert result.is_valid

    def test_loopback(self, validator: CommandValidator) -> None:
        result = validator.validate("nmap 127.0.0.1")
        assert result.is_valid

    def test_cidr_private(self, validator: CommandValidator) -> None:
        result = validator.validate("nmap 192.168.1.0/24")
        assert result.is_valid

    def test_public_ip_rejected_by_default(self, validator: CommandValidator) -> None:
        result = validator.validate("nmap 8.8.8.8")
        assert not result.is_valid
        assert result.reason == RejectionReason.PUBLIC_TARGET

    def test_public_ip_allowed_when_configured(
        self, permissive_validator: CommandValidator
    ) -> None:
        result = permissive_validator.validate("nmap 8.8.8.8")
        assert result.is_valid

    def test_invalid_target(self, validator: CommandValidator) -> None:
        # Token con caracteres ilegales para IP/CIDR/hostname
        result = validator.validate("nmap not_a_valid_target!")
        assert not result.is_valid
        assert result.reason == RejectionReason.INVALID_TARGET

    def test_hostname_accepted(self, validator: CommandValidator) -> None:
        # Hostnames se aceptan sin resolver.
        result = validator.validate("nmap example.local")
        assert result.is_valid


# ─── Capa 4: riesgo y privilegios ─────────────────────────────
class TestRiskAndPrivileges:
    """Cálculo de nivel de riesgo (RF-09) y privilegios (RS-06)."""

    def test_low_risk_simple_scan(self, validator: CommandValidator) -> None:
        result = validator.validate("nmap 192.168.1.1")
        assert result.is_valid
        assert result.risk_level == RiskLevel.LOW
        assert not result.requires_root

    def test_medium_risk_privileged_flag(self, validator: CommandValidator) -> None:
        result = validator.validate("nmap -sS 192.168.1.1")
        assert result.is_valid
        assert result.risk_level == RiskLevel.MEDIUM
        assert result.requires_root

    def test_medium_risk_intrusive_flag(self, validator: CommandValidator) -> None:
        result = validator.validate("nmap -T4 192.168.1.1")
        assert result.is_valid
        assert result.risk_level == RiskLevel.MEDIUM

    def test_high_risk_public_target(
        self, permissive_validator: CommandValidator
    ) -> None:
        result = permissive_validator.validate("nmap 8.8.8.8")
        assert result.is_valid
        assert result.risk_level == RiskLevel.HIGH

    def test_high_risk_public_target_with_privileged_flag(
        self, permissive_validator: CommandValidator
    ) -> None:
        result = permissive_validator.validate("nmap -sS 8.8.8.8")
        assert result.is_valid
        assert result.risk_level == RiskLevel.HIGH
        assert result.requires_root

    def test_os_detection_requires_root(self, validator: CommandValidator) -> None:
        result = validator.validate("nmap -O 192.168.1.1")
        assert result.is_valid
        assert result.requires_root

    def test_aggressive_requires_root(self, validator: CommandValidator) -> None:
        result = validator.validate("nmap -A 192.168.1.1")
        assert result.is_valid
        assert result.requires_root

    def test_risk_factors_populated(self, validator: CommandValidator) -> None:
        result = validator.validate("nmap -sS -T4 192.168.1.1")
        assert result.is_valid
        assert len(result.risk_factors) >= 1
