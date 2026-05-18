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


# ─── Modelos y timeouts por perfil ───────────────────────────
class TestActiveModelByProfile:
    def test_cpu_profile_uses_model_cpu(self) -> None:
        config = SecurityConfig(
            profile=DeploymentProfile.CPU_ONLY,
            model_cpu="llama3.2:3b",
            model_gpu="llama3.1:8b",
        )
        assert config.active_model == "llama3.2:3b"

    def test_gpu_profile_uses_model_gpu(self) -> None:
        config = SecurityConfig(
            profile=DeploymentProfile.GPU_ACCELERATED,
            model_cpu="llama3.2:3b",
            model_gpu="llama3.1:8b",
        )
        assert config.active_model == "llama3.1:8b"

    def test_timeouts_per_profile(self) -> None:
        cpu = SecurityConfig(
            profile=DeploymentProfile.CPU_ONLY,
            cpu_timeouts=(120.0, 500.0),
            gpu_timeouts=(20.0, 60.0),
        )
        gpu = SecurityConfig(
            profile=DeploymentProfile.GPU_ACCELERATED,
            cpu_timeouts=(120.0, 500.0),
            gpu_timeouts=(20.0, 60.0),
        )
        assert cpu.active_timeouts == (120.0, 500.0)
        assert gpu.active_timeouts == (20.0, 60.0)

    def test_rag_active_requires_gpu(self) -> None:
        config = SecurityConfig(
            profile=DeploymentProfile.CPU_ONLY,
            rag_enabled=True,
        )
        assert config.rag_active is False

    def test_rag_active_requires_feedback_too(self) -> None:
        config = SecurityConfig(
            profile=DeploymentProfile.GPU_ACCELERATED,
            rag_enabled=True,
            feedback_enabled=False,
        )
        # Sin feedback no hay nada que indexar; RAG inactivo aunque
        # el flag rag_enabled esté a true.
        assert config.rag_active is False

    def test_rag_active_in_gpu_with_feedback(self) -> None:
        config = SecurityConfig(
            profile=DeploymentProfile.GPU_ACCELERATED,
            rag_enabled=True,
            feedback_enabled=True,
        )
        assert config.rag_active is True


class TestYamlTimeoutsParsing:
    def test_timeouts_as_list(self, tmp_path: Path) -> None:
        path = tmp_path / "security.yaml"
        path.write_text(
            "cpu_timeouts: [100, 200]\ngpu_timeouts: [10, 20]\n",
            encoding="utf-8",
        )
        config = load_config(path)
        assert config.cpu_timeouts == (100.0, 200.0)
        assert config.gpu_timeouts == (10.0, 20.0)

    def test_timeouts_as_dict(self, tmp_path: Path) -> None:
        path = tmp_path / "security.yaml"
        path.write_text(
            "cpu_timeouts:\n  generation: 90\n  interpretation: 300\n",
            encoding="utf-8",
        )
        config = load_config(path)
        assert config.cpu_timeouts == (90.0, 300.0)

    def test_invalid_timeouts_use_default(self, tmp_path: Path) -> None:
        path = tmp_path / "security.yaml"
        path.write_text("cpu_timeouts: cualquiercosa\n", encoding="utf-8")
        config = load_config(path)
        assert config.cpu_timeouts == (180.0, 600.0)


# ─── Regresión: replace() preserva campos no listados ───────
class TestConfigReplacePreservesFields:
    """Cuando la CLI muta la config (allow-flag, allow-network,
    allow-nse-category, set), usa dataclasses.replace. Esto preserva
    los campos no listados explícitamente (profile, model_gpu, etc.).

    Antes del fix de Fase 2.2, el código construía SecurityConfig(...)
    sólo con un subconjunto de campos, lo que reseteaba silenciosamente
    profile, model_cpu, model_gpu, rag_enabled, etc. a sus defaults.
    """

    def test_replace_preserves_profile_and_models(self) -> None:
        from dataclasses import replace

        cfg = SecurityConfig(
            profile=DeploymentProfile.GPU_ACCELERATED,
            rag_enabled=True,
            model_gpu="qwen2.5:14b-instruct-q8_0",
            cpu_timeouts=(99.0, 88.0),
            gpu_timeouts=(11.0, 22.0),
            extra_allowed_flags=frozenset({"-A"}),
        )
        # Simulamos lo que hace _cmd_config_allow_flag tras el fix
        new = replace(
            cfg,
            extra_allowed_flags=frozenset(cfg.extra_allowed_flags | {"-D"}),
        )

        # Campos preservados
        assert new.profile == DeploymentProfile.GPU_ACCELERATED
        assert new.rag_enabled is True
        assert new.model_gpu == "qwen2.5:14b-instruct-q8_0"
        assert new.cpu_timeouts == (99.0, 88.0)
        assert new.gpu_timeouts == (11.0, 22.0)
        # Campo actualizado
        assert "-A" in new.extra_allowed_flags
        assert "-D" in new.extra_allowed_flags

    def test_replace_preserves_when_adding_nse_category(self) -> None:
        from dataclasses import replace

        cfg = SecurityConfig(
            profile=DeploymentProfile.GPU_ACCELERATED,
            model_gpu="qwen2.5:14b-instruct-q8_0",
            extra_allowed_nse_categories=frozenset({"intrusive"}),
        )
        new = replace(
            cfg,
            extra_allowed_nse_categories=frozenset(
                cfg.extra_allowed_nse_categories | {"vuln"}
            ),
        )
        assert "intrusive" in new.extra_allowed_nse_categories
        assert "vuln" in new.extra_allowed_nse_categories
        # Crítico: profile y model_gpu siguen ahí
        assert new.profile == DeploymentProfile.GPU_ACCELERATED
        assert new.model_gpu == "qwen2.5:14b-instruct-q8_0"
