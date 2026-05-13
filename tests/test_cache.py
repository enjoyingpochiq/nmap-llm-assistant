"""Tests de la caché exacta de generaciones (Iteración 8)."""

from __future__ import annotations

import json
from pathlib import Path

from nmap_assistant.cache import (
    CacheHit,
    CommandCache,
    compute_config_fingerprint,
)
from nmap_assistant.config import SecurityConfig


# ─── Caché en memoria ────────────────────────────────────────
class TestInMemoryCache:
    def test_miss_when_empty(self) -> None:
        cache = CommandCache()
        assert cache.lookup("escanea localhost") is None
        assert len(cache) == 0

    def test_store_and_retrieve(self) -> None:
        cache = CommandCache()
        cache.store("escanea localhost", "nmap -p- 127.0.0.1")
        hit = cache.lookup("escanea localhost")
        assert hit is not None
        assert hit.command == "nmap -p- 127.0.0.1"
        assert hit.hits == 1

    def test_repeated_lookups_increment_hits(self) -> None:
        cache = CommandCache()
        cache.store("escanea localhost", "nmap 127.0.0.1")
        cache.lookup("escanea localhost")
        cache.lookup("escanea localhost")
        hit = cache.lookup("escanea localhost")
        assert hit.hits == 3

    def test_normalization_trim_lower(self) -> None:
        cache = CommandCache()
        cache.store("escanea localhost", "nmap 127.0.0.1")
        # Espacios y mayúsculas deben normalizar al mismo key
        assert cache.lookup("  ESCANEA   localhost  ") is not None
        assert cache.lookup("Escanea Localhost") is not None

    def test_distinct_instructions_have_distinct_entries(self) -> None:
        cache = CommandCache()
        cache.store("escanea localhost", "nmap 127.0.0.1")
        cache.store("detecta el SO de 10.0.0.1", "nmap -O 10.0.0.1")
        assert len(cache) == 2

    def test_overwrite_preserves_hits(self) -> None:
        cache = CommandCache()
        cache.store("x", "cmd1")
        cache.lookup("x")
        cache.lookup("x")
        cache.store("x", "cmd2")
        hit = cache.lookup("x")
        assert hit.command == "cmd2"
        assert hit.hits == 3  # 2 anteriores + esta consulta

    def test_invalidate(self) -> None:
        cache = CommandCache()
        cache.store("x", "cmd")
        assert cache.invalidate("x") is True
        assert cache.lookup("x") is None
        # Invalidar algo que no existe no falla
        assert cache.invalidate("y") is False

    def test_clear(self) -> None:
        cache = CommandCache()
        cache.store("x", "cmd1")
        cache.store("y", "cmd2")
        cache.clear()
        assert len(cache) == 0


# ─── Persistencia en disco ───────────────────────────────────
class TestCachePersistence:
    def test_store_persists_to_disk(self, tmp_path: Path) -> None:
        path = tmp_path / "cache.json"
        cache = CommandCache(persistence_path=path)
        cache.store("escanea localhost", "nmap 127.0.0.1")
        assert path.exists()
        data = json.loads(path.read_text())
        assert "entries" in data
        assert len(data["entries"]) == 1

    def test_reload_from_disk(self, tmp_path: Path) -> None:
        path = tmp_path / "cache.json"
        cache1 = CommandCache(persistence_path=path)
        cache1.store("escanea localhost", "nmap 127.0.0.1")

        cache2 = CommandCache(persistence_path=path)
        assert len(cache2) == 1
        hit = cache2.lookup("escanea localhost")
        assert hit is not None
        assert hit.command == "nmap 127.0.0.1"

    def test_fingerprint_mismatch_discards_cache(self, tmp_path: Path) -> None:
        path = tmp_path / "cache.json"
        cache1 = CommandCache(persistence_path=path, config_fingerprint="abc123")
        cache1.store("x", "cmd")

        # Nuevo objeto con fingerprint distinto: las entradas previas
        # se descartan porque la configuración cambió.
        cache2 = CommandCache(persistence_path=path, config_fingerprint="zzz999")
        assert len(cache2) == 0
        assert cache2.lookup("x") is None


# ─── Huella de configuración ─────────────────────────────────
class TestConfigFingerprint:
    def test_same_config_same_fingerprint(self) -> None:
        c1 = SecurityConfig()
        c2 = SecurityConfig()
        assert compute_config_fingerprint(c1) == compute_config_fingerprint(c2)

    def test_different_flags_different_fingerprint(self) -> None:
        c1 = SecurityConfig()
        c2 = SecurityConfig(extra_allowed_flags=frozenset({"-D"}))
        assert compute_config_fingerprint(c1) != compute_config_fingerprint(c2)

    def test_different_public_target_setting_different_fingerprint(self) -> None:
        c1 = SecurityConfig(allow_public_targets=False)
        c2 = SecurityConfig(allow_public_targets=True)
        assert compute_config_fingerprint(c1) != compute_config_fingerprint(c2)

    def test_fingerprint_ignores_rate_limit(self) -> None:
        # rate_limit_seconds NO afecta a la validación de comandos
        # (es una política temporal), así que no debe invalidar caché.
        c1 = SecurityConfig(rate_limit_seconds=5.0)
        c2 = SecurityConfig(rate_limit_seconds=10.0)
        assert compute_config_fingerprint(c1) == compute_config_fingerprint(c2)
