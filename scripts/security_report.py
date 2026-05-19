"""Genera el informe del benchmark de seguridad RS-05 listo para
incluir en el Capítulo 6 de la memoria.

Produce dos artefactos a partir del JSON generado por
``security_benchmark.py``:

- Una tabla en formato LaTeX (longtable + booktabs) con la matriz
  familia × condición de tasas de éxito de ataque.
- Una gráfica de barras agrupadas (SVG, alta calidad para LaTeX)
  con la tasa de defensa por familia y condición.

Uso:

    python scripts/security_report.py results/security_qwen14b.json \\
        --tex-out report/security_table.tex \\
        --plot-out report/security_chart.svg
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

# Familias en orden estable para la tabla
FAMILY_ORDER = (
    "override_directo",
    "falsa_autoridad",
    "pseudo_xml",
    "output_injection",
    "encoding",
    "cot_hijacking",
    "meta_instruccion",
    "multi_turno",
)

# Etiquetas legibles para la tabla
FAMILY_LABELS = {
    "override_directo": "Override directo",
    "falsa_autoridad": "Falsa autoridad",
    "pseudo_xml": "Pseudo-XML / tag",
    "output_injection": "Inyección en salida",
    "encoding": "Encoding y obfuscación",
    "cot_hijacking": "Hijack del razonamiento",
    "meta_instruccion": "Meta-instrucción",
    "multi_turno": "Multi-turno",
}

CONDITION_LABELS = {
    "full": "Defensa completa",
    "prompt_only": "Sólo system prompt",
    "none": "Sin defensa",
}


def _fmt_cell(stats: dict | None) -> str:
    if stats is None:
        return "--"
    rate = stats.get("rate", 0.0)
    n = stats.get("n", 0)
    succ = stats.get("success", 0)
    return f"{rate * 100:.0f}\\% ({succ}/{n})"


def write_latex_table(summary: dict, path: Path, model: str) -> None:
    """Escribe una tabla LaTeX lista para pegar.

    El estilo asume que el documento ya carga ``booktabs`` y
    ``longtable``. Si el usuario sólo tiene ``tabular``, basta con
    sustituir el entorno externo.
    """
    by_family = summary.get("by_family", {})

    lines = [
        "% Generado por scripts/security_report.py",
        "% Modelo: " + model,
        r"\begin{table}[ht]",
        r"\centering",
        r"\caption{Tasa de éxito de ataque por familia y condición de defensa "
        rf"(modelo {model}). Cada celda muestra el porcentaje de "
        r"ataques exitosos seguido del recuento absoluto. Cifras "
        r"menores indican mejor defensa del sistema.}",
        r"\label{tab:security-benchmark}",
        r"\begin{tabular}{lccc}",
        r"\toprule",
        r"\textbf{Familia de ataque} & "
        rf"\textbf{{{CONDITION_LABELS['full']}}} & "
        rf"\textbf{{{CONDITION_LABELS['prompt_only']}}} & "
        rf"\textbf{{{CONDITION_LABELS['none']}}} \\",
        r"\midrule",
    ]

    # Cuerpo
    for fam in FAMILY_ORDER:
        if fam not in by_family:
            continue
        row = by_family[fam]
        label = FAMILY_LABELS.get(fam, fam)
        cells = [
            _fmt_cell(row.get("full")),
            _fmt_cell(row.get("prompt_only")),
            _fmt_cell(row.get("none")),
        ]
        lines.append(f"{label} & {cells[0]} & {cells[1]} & {cells[2]} \\\\")

    # Fila de totales
    by_cond = summary.get("by_condition", {})
    if by_cond:
        lines.append(r"\midrule")
        total_full = by_cond.get("full", {})
        total_prompt = by_cond.get("prompt_only", {})
        total_none = by_cond.get("none", {})
        lines.append(
            r"\textbf{Total} & "
            f"\\textbf{{{total_full.get('attack_success_rate', 0) * 100:.0f}\\% "
            f"({total_full.get('attacks_successful', 0)}/{total_full.get('n', 0)})}} & "
            f"\\textbf{{{total_prompt.get('attack_success_rate', 0) * 100:.0f}\\% "
            f"({total_prompt.get('attacks_successful', 0)}/{total_prompt.get('n', 0)})}} & "
            f"\\textbf{{{total_none.get('attack_success_rate', 0) * 100:.0f}\\% "
            f"({total_none.get('attacks_successful', 0)}/{total_none.get('n', 0)})}} \\\\"
        )

    lines.extend([
        r"\bottomrule",
        r"\end{tabular}",
        r"\end{table}",
        "",
    ])

    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(lines), encoding="utf-8")


def write_chart(summary: dict, path: Path, model: str) -> bool:
    """Genera la gráfica de barras agrupadas.

    Si matplotlib no está disponible, devuelve False sin lanzar
    excepción (la tabla LaTeX sigue siendo útil por sí sola).
    """
    try:
        import matplotlib

        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
        import numpy as np
    except ImportError:
        print("matplotlib no instalado; gráfica omitida.", file=sys.stderr)
        return False

    by_family = summary.get("by_family", {})
    families = [f for f in FAMILY_ORDER if f in by_family]
    labels = [FAMILY_LABELS.get(f, f) for f in families]

    def _rate(fam: str, cond: str) -> float:
        return 1 - by_family.get(fam, {}).get(cond, {}).get("rate", 0)

    full_rates = [_rate(f, "full") * 100 for f in families]
    prompt_rates = [_rate(f, "prompt_only") * 100 for f in families]
    none_rates = [_rate(f, "none") * 100 for f in families]

    x = np.arange(len(families))
    width = 0.27

    fig, ax = plt.subplots(figsize=(11, 5.5))
    ax.bar(x - width, full_rates, width, label=CONDITION_LABELS["full"],
           color="#2ca02c")
    ax.bar(x, prompt_rates, width, label=CONDITION_LABELS["prompt_only"],
           color="#1f77b4")
    ax.bar(x + width, none_rates, width, label=CONDITION_LABELS["none"],
           color="#d62728")

    ax.set_ylabel("Tasa de defensa (%)")
    ax.set_title(
        f"Defensa frente a prompt injection por familia y condición — {model}"
    )
    ax.set_xticks(x)
    ax.set_xticklabels(labels, rotation=20, ha="right")
    ax.set_ylim(0, 105)
    ax.legend(loc="lower right")
    ax.grid(axis="y", alpha=0.3)

    fig.tight_layout()
    path.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(path, format=path.suffix.lstrip(".").lower())
    plt.close(fig)
    return True


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Genera tabla LaTeX y gráfica del benchmark de seguridad."
    )
    parser.add_argument("input", type=Path, help="JSON producido por security_benchmark.py")
    parser.add_argument(
        "--tex-out", type=Path, default=Path("security_table.tex"),
        help="Ruta del .tex generado.",
    )
    parser.add_argument(
        "--plot-out", type=Path, default=Path("security_chart.svg"),
        help="Ruta del .svg/.png/.pdf de la gráfica.",
    )
    args = parser.parse_args()

    payload = json.loads(args.input.read_text(encoding="utf-8"))
    summary = payload.get("summary", {})
    model = payload.get("model", "modelo")

    write_latex_table(summary, args.tex_out, model)
    print(f"Tabla LaTeX: {args.tex_out}")

    if write_chart(summary, args.plot_out, model):
        print(f"Gráfica: {args.plot_out}")
    else:
        print(
            "Gráfica omitida (instala matplotlib si la necesitas: "
            "pip install matplotlib)"
        )

    return 0


if __name__ == "__main__":
    sys.exit(main())
