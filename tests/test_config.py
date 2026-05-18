"""Tests del módulo de configuración."""

from __future__ import annotations

from pathlib import Path

from nmap_assistant.config import SecurityConfig, load_config


class TestSecurityConfigDefaults:
    """Comprobaciones sobre los valores por defecto."""

    def test_default_flags_include_common(self) -> None:
        config = SecurityConfig()
        for f in ["-sS", "-sV", "-O", "-A", "-p-", "-F"]:
            assert f in config.allowed_flags

    def test_default_flags_exclude_dangerous(self) -> None:
        config = SecurityConfig()
        for f in ["-D", "-S", "-iL", "--data", "--spoof-mac"]:
            assert f not in config.allowed_flags

    def test_default_networks_include_rfc1918(self) -> None:
        config = SecurityConfig()
        nets = config.allowed_networks
        assert "10.0.0.0/8" in nets
        assert "172.16.0.0/12" in nets
        assert "192.168.0.0/16" in nets

    def test_extra_flags_extend_defaults(self) -> None:
        config = SecurityConfig(extra_allowed_flags=frozenset({"-D"}))
        assert "-D" in config.allowed_flags
        # Los por defecto siguen presentes
        assert "-sS" in config.allowed_flags

    def test_extra_networks_extend_defaults(self) -> None:
        config = SecurityConfig(extra_allowed_networks=("203.0.113.0/24",))
        assert "203.0.113.0/24" in config.allowed_networks
        assert "10.0.0.0/8" in config.allowed_networks

    def test_default_nse_categories(self) -> None:
        config = SecurityConfig()
        assert "safe" in config.allowed_nse_categories
        assert "default" in config.allowed_nse_categories
        # Categorías peligrosas no incluidas
        assert "intrusive" not in config.allowed_nse_categories
        assert "exploit" not in config.allowed_nse_categories


class TestConfigLoading:
    """Carga desde fichero YAML."""

    def test_creates_default_when_missing(self, tmp_path: Path) -> None:
        config_path = tmp_path / "security.yaml"
        config = load_config(config_path)

        assert config_path.exists()
        # Debe tener los valores por defecto
        assert config.allow_public_targets is False
        assert config.rate_limit_seconds == 5.0

    def test_loads_user_overrides(self, tmp_path: Path) -> None:
        config_path = tmp_path / "security.yaml"
        config_path.write_text(
            "extra_allowed_flags:\n"
            "  - '-D'\n"
            "  - '--spoof-mac'\n"
            "extra_allowed_networks:\n"
            "  - '203.0.113.0/24'\n"
            "allow_public_targets: true\n"
            "rate_limit_seconds: 1.5\n"
            "max_regeneration_attempts: 5\n"
        )
        config = load_config(config_path)

        assert "-D" in config.allowed_flags
        assert "--spoof-mac" in config.allowed_flags
        assert "203.0.113.0/24" in config.allowed_networks
        assert config.allow_public_targets is True
        assert config.rate_limit_seconds == 1.5
        assert config.max_regeneration_attempts == 5

    def test_handles_missing_fields(self, tmp_path: Path) -> None:
        config_path = tmp_path / "security.yaml"
        config_path.write_text("rate_limit_seconds: 2.0\n")
        config = load_config(config_path)

        assert config.rate_limit_seconds == 2.0
        # El resto debe tener los valores por defecto
        assert config.allow_public_targets is False
        assert config.max_regeneration_attempts == 3

    def test_handles_empty_file(self, tmp_path: Path) -> None:
        config_path = tmp_path / "security.yaml"
        config_path.write_text("")
        config = load_config(config_path)

        # Debe usar todos los valores por defecto
        assert config.rate_limit_seconds == 5.0


# ─── Resolución automática de la ruta de configuración ──────
class TestConfigPathResolution:
    """La resolución de ruta del YAML debe respetar las prioridades:
    argumento explícito > env var > cwd > repo root > /app."""

    def test_explicit_path_wins_over_env(
        self, tmp_path: Path, monkeypatch
    ) -> None:
        explicit = tmp_path / "explicit.yaml"
        explicit.write_text("rate_limit_seconds: 7.0\n")
        other = tmp_path / "other.yaml"
        other.write_text("rate_limit_seconds: 99.0\n")
        monkeypatch.setenv("NMAP_ASSISTANT_CONFIG", str(other))

        config = load_config(explicit)
        assert config.rate_limit_seconds == 7.0

    def test_env_var_used_when_no_explicit(
        self, tmp_path: Path, monkeypatch
    ) -> None:
        target = tmp_path / "via_env.yaml"
        target.write_text("rate_limit_seconds: 11.0\n")
        monkeypatch.setenv("NMAP_ASSISTANT_CONFIG", str(target))

        config = load_config()
        assert config.rate_limit_seconds == 11.0

    def test_cwd_relative_used_when_no_env(
        self, tmp_path: Path, monkeypatch
    ) -> None:
        # Crea un cwd nuevo con su subdirectorio config/
        cwd = tmp_path / "fakecwd"
        config_dir = cwd / "config"
        config_dir.mkdir(parents=True)
        (config_dir / "security.yaml").write_text("rate_limit_seconds: 13.0\n")

        monkeypatch.delenv("NMAP_ASSISTANT_CONFIG", raising=False)
        monkeypatch.chdir(cwd)

        config = load_config()
        assert config.rate_limit_seconds == 13.0
