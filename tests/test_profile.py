"""Tests del sistema de perfiles de despliegue (Iteración 8)."""

from __future__ import annotations

import os
from pathlib import Path
from unittest.mock import patch

from nmap_assistant.config import DeploymentProfile, SecurityConfig, load_config


class TestDeploymentProfile:
    def test_default_is_cpu_only(self) -> None:
        config = SecurityConfig()
        assert config.profile == DeploymentProfile.CPU_ONLY

    def test_profile_values(self) -> None:
        assert DeploymentProfile("cpu_only") == DeploymentProfile.CPU_ONLY
        assert (
            DeploymentProfile("gpu_accelerated")
            == DeploymentProfile.GPU_ACCELERATED
        )


class TestProfileFromYAML:
    def test_loads_cpu_only_from_yaml(self, tmp_path: Path) -> None:
        path = tmp_path / "security.yaml"
        path.write_text("profile: cpu_only\n", encoding="utf-8")
        config = load_config(path)
        assert config.profile == DeploymentProfile.CPU_ONLY

    def test_loads_gpu_from_yaml(self, tmp_path: Path) -> None:
        path = tmp_path / "security.yaml"
        path.write_text("profile: gpu_accelerated\n", encoding="utf-8")
        config = load_config(path)
        assert config.profile == DeploymentProfile.GPU_ACCELERATED

    def test_invalid_profile_falls_back(self, tmp_path: Path) -> None:
        path = tmp_path / "security.yaml"
        path.write_text("profile: cuanticobasura\n", encoding="utf-8")
        config = load_config(path)
        assert config.profile == DeploymentProfile.CPU_ONLY

    def test_missing_profile_defaults_to_cpu_only(self, tmp_path: Path) -> None:
        path = tmp_path / "security.yaml"
        path.write_text("rate_limit_seconds: 5\n", encoding="utf-8")
        config = load_config(path)
        assert config.profile == DeploymentProfile.CPU_ONLY


class TestProfileFromEnvVar:
    def test_env_overrides_yaml(self, tmp_path: Path) -> None:
        path = tmp_path / "security.yaml"
        path.write_text("profile: cpu_only\n", encoding="utf-8")

        with patch.dict(os.environ, {"NMAP_ASSISTANT_PROFILE": "gpu_accelerated"}):
            config = load_config(path)

        assert config.profile == DeploymentProfile.GPU_ACCELERATED

    def test_env_invalid_keeps_yaml(self, tmp_path: Path) -> None:
        path = tmp_path / "security.yaml"
        path.write_text("profile: gpu_accelerated\n", encoding="utf-8")

        with patch.dict(os.environ, {"NMAP_ASSISTANT_PROFILE": "noexiste"}):
            config = load_config(path)

        assert config.profile == DeploymentProfile.GPU_ACCELERATED


class TestCacheFeedbackFlags:
    def test_defaults_enabled(self) -> None:
        config = SecurityConfig()
        assert config.cache_enabled is True
        assert config.feedback_enabled is True

    def test_disable_via_yaml(self, tmp_path: Path) -> None:
        path = tmp_path / "security.yaml"
        path.write_text(
            "cache_enabled: false\nfeedback_enabled: false\n",
            encoding="utf-8",
        )
        config = load_config(path)
        assert config.cache_enabled is False
        assert config.feedback_enabled is False
