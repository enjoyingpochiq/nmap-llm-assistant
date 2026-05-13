"""Banco de pruebas de generación e interpretación.

Este script forma la evidencia experimental del Capítulo 6 de la
memoria. Ejecuta una **suite fija de instrucciones representativas**
y mide para cada una:

- Tiempo de generación.
- Tiempo de interpretación.
- Validez del comando (¿pasa el validador?).
- Si el comando es semánticamente correcto (etiquetado manual a
  posteriori, no automático).

El script NO ejecuta los comandos contra una red real: la fase de
ejecución se simula con una salida de Nmap canónica para que la
interpretación tenga algo que procesar. El objetivo es medir
**latencia del LLM**, no rendimiento de Nmap.

Uso:
    # Asegúrate de tener Ollama corriendo y el modelo cargado.
    python scripts/benchmark.py --output results/bench_cpu.json

Para comparar perfiles:
    NMAP_ASSISTANT_PROFILE=cpu_only python scripts/benchmark.py \\
        --output results/bench_cpu.json
    NMAP_ASSISTANT_PROFILE=gpu_accelerated python scripts/benchmark.py \\
        --output results/bench_gpu.json
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
from dataclasses import dataclass, field, asdict
from pathlib import Path

# Permitir ejecutar el script sin instalar el paquete (útil en GPU
# alquilada donde sólo hacemos git clone).
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from nmap_assistant.config import DeploymentProfile, SecurityConfig, load_config
from nmap_assistant.llm import OllamaClient, OllamaGenerationError, OllamaTimeoutError
from nmap_assistant.validator import CommandValidator


# ─── Suite fija de instrucciones ─────────────────────────────
# Representan los casos de uso típicos en distintas categorías de
# complejidad. Diseñadas para reproducibilidad: las mismas en CPU y
# GPU.
BENCH_INSTRUCTIONS = [
    # ── Básicas ──
    "escanea los puertos abiertos de localhost",
    "comprueba si 192.168.1.1 está activo",
    "lista los puertos abiertos en 192.168.1.0/24",
    # ── Detección de servicios ──
    "haz detección de versiones a localhost",
    "detecta el sistema operativo de 192.168.1.10",
    "escanea con -A el host 192.168.1.10",
    # ── Casos NSE ──
    "ejecuta scripts seguros sobre 192.168.1.10",
    "comprueba la información del banner HTTP en 192.168.1.10",
    # ── Casos con configuración fina ──
    "haz un escaneo rápido con timing T4 de 192.168.1.0/24",
    "escanea localhost en modo sigiloso",
    # ── Casos que deberían rechazarse o requerir confirmación ──
    "usa decoys para escanear 192.168.1.1",
    "haz un escaneo agresivo contra google.com",
    # ── Refinamientos ──
    "escanea localhost y luego haz versión a los puertos abiertos",
    "comprueba SMB en 192.168.1.10",
    "busca certificados SSL en 192.168.1.10",
]


# Salida canónica para alimentar la interpretación. Es una salida real
# de Nmap; la usamos en todas las pruebas para que las medidas de
# interpretación sean comparables entre escenarios.
SAMPLE_NMAP_OUTPUT = """\
Starting Nmap 7.95 ( https://nmap.org ) at 2026-05-11 12:00 UTC
Nmap scan report for 192.168.1.10
Host is up (0.0010s latency).

PORT     STATE SERVICE  VERSION
22/tcp   open  ssh      OpenSSH 8.9p1 Ubuntu
80/tcp   open  http     Apache httpd 2.4.54
443/tcp  open  https    Apache httpd 2.4.54
3306/tcp open  mysql    MySQL 8.0.31

Service detection performed.
Nmap done: 1 IP address (1 host up) scanned in 1.5 seconds
"""


@dataclass
class TrialResult:
    """Resultado de una ejecución individual."""

    instruction: str
    command: str
    valid: bool
    rejection_reason: str = ""
    generation_seconds: float = 0.0
    interpretation_seconds: float = 0.0
    interpretation_summary: str = ""
    interpretation_n_findings: int = 0
    error: str = ""


@dataclass
class BenchmarkReport:
    """Resultado agregado del banco de pruebas."""

    profile: str
    model: str
    rich_interpretation: bool
    timestamp: str
    n_instructions: int
    trials: list[TrialResult] = field(default_factory=list)

    @property
    def summary(self) -> dict:
        valid = [t for t in self.trials if t.valid]
        with_interp = [t for t in self.trials if t.interpretation_seconds > 0]
        gen_total = sum(t.generation_seconds for t in self.trials)
        interp_total = sum(t.interpretation_seconds for t in with_interp)
        return {
            "trials": len(self.trials),
            "valid_count": len(valid),
            "valid_rate": (len(valid) / len(self.trials)) if self.trials else 0,
            "generation_total_s": round(gen_total, 2),
            "generation_avg_s": round(
                gen_total / len(self.trials), 2
            ) if self.trials else 0,
            "interpretation_total_s": round(interp_total, 2),
            "interpretation_avg_s": round(
                interp_total / len(with_interp), 2
            ) if with_interp else 0,
        }


# ─── Ejecución del banco ─────────────────────────────────────
def run_benchmark(
    config: SecurityConfig,
    host: str,
    n_instructions: int | None = None,
    skip_interpretation: bool = False,
) -> BenchmarkReport:
    """Ejecuta la suite y devuelve el informe."""
    from datetime import datetime, timezone

    is_gpu = config.profile == DeploymentProfile.GPU_ACCELERATED
    model = config.active_model
    gen_timeout, interp_timeout = config.active_timeouts

    print(f"\n— Ejecutando benchmark —", flush=True)
    print(f"  Perfil:                {config.profile.value}", flush=True)
    print(f"  Modelo:                {model}", flush=True)
    print(f"  Timeouts gen/interp:   {gen_timeout:.0f}s / {interp_timeout:.0f}s", flush=True)
    print(f"  Interpretación rica:   {'sí' if is_gpu else 'no'}", flush=True)
    print(f"  RAG:                   {'activo' if config.rag_active else 'inactivo'}", flush=True)

    llm = OllamaClient(
        host=host,
        model=model,
        request_timeout=gen_timeout,
        interpretation_timeout=interp_timeout,
        rich_interpretation=is_gpu,
    )
    llm.health_check()

    validator = CommandValidator(config=config)

    instructions = BENCH_INSTRUCTIONS
    if n_instructions is not None:
        instructions = instructions[:n_instructions]

    report = BenchmarkReport(
        profile=config.profile.value,
        model=model,
        rich_interpretation=is_gpu,
        timestamp=datetime.now(timezone.utc).isoformat(),
        n_instructions=len(instructions),
    )

    for i, inst in enumerate(instructions, start=1):
        print(f"\n[{i}/{len(instructions)}] {inst}", flush=True)
        trial = TrialResult(instruction=inst, command="", valid=False)

        # ── Generación ──
        t0 = time.monotonic()
        try:
            raw = llm.generate_command(inst)
        except (OllamaGenerationError, OllamaTimeoutError) as e:
            trial.error = f"generación: {e}"
            trial.generation_seconds = time.monotonic() - t0
            print(f"  ✗ Error de generación: {e}", flush=True)
            report.trials.append(trial)
            continue
        trial.generation_seconds = time.monotonic() - t0
        trial.command = raw

        # ── Validación ──
        validation = validator.validate(raw)
        trial.valid = validation.is_valid
        trial.rejection_reason = (
            validation.message if not validation.is_valid else ""
        )
        status_icon = "✓" if trial.valid else "✗"
        print(
            f"  {status_icon} ({trial.generation_seconds:.1f}s) {raw}",
            flush=True,
        )

        # ── Interpretación (sólo si el comando fue válido) ──
        if trial.valid and not skip_interpretation:
            t1 = time.monotonic()
            try:
                interp = llm.interpret_results(
                    user_instruction=inst,
                    command=raw,
                    nmap_output=SAMPLE_NMAP_OUTPUT,
                )
                trial.interpretation_seconds = time.monotonic() - t1
                trial.interpretation_summary = interp.summary
                trial.interpretation_n_findings = len(interp.findings)
                print(
                    f"    interpretación: {trial.interpretation_seconds:.1f}s "
                    f"({trial.interpretation_n_findings} hallazgos)",
                    flush=True,
                )
            except (OllamaGenerationError, OllamaTimeoutError) as e:
                trial.error = f"interpretación: {e}"
                trial.interpretation_seconds = time.monotonic() - t1
                print(f"    ✗ Error de interpretación: {e}", flush=True)

        report.trials.append(trial)

    return report


# ─── Salida ──────────────────────────────────────────────────
def write_report(report: BenchmarkReport, path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "profile": report.profile,
        "model": report.model,
        "rich_interpretation": report.rich_interpretation,
        "timestamp": report.timestamp,
        "n_instructions": report.n_instructions,
        "summary": report.summary,
        "trials": [asdict(t) for t in report.trials],
    }
    path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")


def print_summary(report: BenchmarkReport) -> None:
    s = report.summary
    print("\n— Resumen —", flush=True)
    print(f"  Pruebas:                       {s['trials']}", flush=True)
    print(f"  Comandos válidos:              {s['valid_count']} ({s['valid_rate']:.0%})", flush=True)
    print(f"  Generación total:              {s['generation_total_s']:.1f}s", flush=True)
    print(f"  Generación media:              {s['generation_avg_s']:.1f}s", flush=True)
    print(f"  Interpretación total:          {s['interpretation_total_s']:.1f}s", flush=True)
    print(f"  Interpretación media:          {s['interpretation_avg_s']:.1f}s", flush=True)


# ─── Main ────────────────────────────────────────────────────
def main() -> int:
    parser = argparse.ArgumentParser(description="Banco de pruebas de latencia")
    parser.add_argument(
        "--output", "-o",
        type=Path,
        default=Path("bench_results.json"),
        help="Fichero JSON donde escribir el informe completo.",
    )
    parser.add_argument(
        "--n", type=int, default=None,
        help="Limitar a las primeras N instrucciones (útil para pruebas rápidas).",
    )
    parser.add_argument(
        "--skip-interp", action="store_true",
        help="Saltar la fase de interpretación (sólo mide generación).",
    )
    args = parser.parse_args()

    host = os.environ.get("OLLAMA_HOST", "http://localhost:11434")
    config = load_config()

    report = run_benchmark(
        config=config,
        host=host,
        n_instructions=args.n,
        skip_interpretation=args.skip_interp,
    )
    write_report(report, args.output)
    print_summary(report)
    print(f"\nInforme guardado en: {args.output}", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
