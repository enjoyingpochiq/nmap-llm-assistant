"""Telemetría agregada de la sesión.

Centraliza los contadores que permiten responder a preguntas como:
"¿cuántos comandos se han generado en esta sesión?", "¿qué porcentaje
fue rechazado por el validador?", "¿cuántos tokens ha consumido el LLM
hasta ahora?", "¿qué impacto está teniendo la caché?".

El recolector es **un singleton de sesión**: una sola instancia por
proceso, accesible desde el cliente Ollama (que aporta los datos de
coste de inferencia) y desde el orquestador (que aporta los datos de
eventos: generaciones, rechazos, impactos de caché, uso de RAG).

Esto vale para dos propósitos:

- **Mostrarle al usuario** un comando ``:stats`` con métricas
  agregadas, útil tanto en uso interactivo como durante la defensa
  del proyecto.
- **Capturar datos para el benchmark experimental** del Capítulo 6,
  donde se necesita medir el coste de tokens y el número de
  inferencias para distintos perfiles y modelos.

Decisiones de diseño:

- El recolector vive **en memoria** durante toda la sesión. No se
  persiste a disco: el objetivo es métricas de sesión, no histórico
  longitudinal. Para histórico está el log JSONL de auditoría
  existente.

- El recolector NO conoce el dominio: no le importa qué tipo de
  inferencia es ("generación", "interpretación", "explicación"). Le
  pasas un nombre de operación y él suma. Esto desacopla el módulo
  del resto del sistema y permite extenderlo sin tocar la API.

- Si Ollama no devuelve los contadores (versiones antiguas,
  respuestas truncadas), los tratamos como 0 sin fallar. La pérdida
  de exactitud es preferible a una excepción.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from threading import Lock


@dataclass
class InferenceCost:
    """Coste de una inferencia concreta.

    Los campos coinciden con los nombres usados por Ollama en la
    respuesta de ``/api/generate``, para que la traducción sea
    directa.
    """

    operation: str  # 'generate' | 'regenerate' | 'interpret' | 'explain' | 'embed'
    prompt_tokens: int
    completion_tokens: int
    total_duration_ns: int  # tiempo total de la petición

    @property
    def total_tokens(self) -> int:
        return self.prompt_tokens + self.completion_tokens


@dataclass
class TelemetryCollector:
    """Acumulador de métricas de sesión.

    Es thread-safe por si en el futuro la CLI ejecuta el LLM en un
    hilo separado (actualmente la inferencia es síncrona, pero
    mejor preparado).
    """

    # ─── Costes de inferencia ────────────────────────────────
    inferences: list[InferenceCost] = field(default_factory=list)

    # ─── Eventos de orquestación ─────────────────────────────
    # Número de instrucciones que el usuario ha lanzado.
    instructions_submitted: int = 0
    # Generaciones que han producido un comando válido (incluyendo
    # las que vinieron de caché).
    generations_accepted: int = 0
    # Generaciones que llegaron al final del ciclo de re-generación
    # sin obtener un comando válido.
    generations_rejected: int = 0
    # Impactos de caché (no requirieron llamar al LLM).
    cache_hits: int = 0
    # Consultas al índice semántico (RAG) que devolvieron al menos
    # un ejemplo por encima del umbral.
    rag_useful_queries: int = 0
    # Total de consultas al RAG (incluidas las que no devolvieron nada).
    rag_total_queries: int = 0
    # Ejecuciones de Nmap completadas correctamente.
    nmap_executions_ok: int = 0
    # Ejecuciones que terminaron con error o fueron interrumpidas.
    nmap_executions_error: int = 0

    _lock: Lock = field(default_factory=Lock, repr=False, compare=False)

    # ─── API pública ─────────────────────────────────────────
    def record_inference(
        self,
        operation: str,
        prompt_tokens: int,
        completion_tokens: int,
        total_duration_ns: int = 0,
    ) -> None:
        """Registra el coste de una inferencia individual."""
        with self._lock:
            self.inferences.append(
                InferenceCost(
                    operation=operation,
                    prompt_tokens=int(prompt_tokens or 0),
                    completion_tokens=int(completion_tokens or 0),
                    total_duration_ns=int(total_duration_ns or 0),
                )
            )

    def record_instruction(self) -> None:
        with self._lock:
            self.instructions_submitted += 1

    def record_generation_accepted(self) -> None:
        with self._lock:
            self.generations_accepted += 1

    def record_generation_rejected(self) -> None:
        with self._lock:
            self.generations_rejected += 1

    def record_cache_hit(self) -> None:
        with self._lock:
            self.cache_hits += 1

    def record_rag_query(self, useful: bool) -> None:
        with self._lock:
            self.rag_total_queries += 1
            if useful:
                self.rag_useful_queries += 1

    def record_nmap_execution(self, success: bool) -> None:
        with self._lock:
            if success:
                self.nmap_executions_ok += 1
            else:
                self.nmap_executions_error += 1

    # ─── Resúmenes ───────────────────────────────────────────
    def summary(self) -> dict:
        """Vista agregada de las métricas, lista para mostrar al usuario.

        Cualquier división por cero se trata como 0 (sesión vacía).
        """
        with self._lock:
            n = len(self.inferences)
            total_prompt = sum(i.prompt_tokens for i in self.inferences)
            total_completion = sum(i.completion_tokens for i in self.inferences)
            total_duration = sum(i.total_duration_ns for i in self.inferences)
            total_tokens = total_prompt + total_completion

            by_op: dict[str, dict] = {}
            for inf in self.inferences:
                slot = by_op.setdefault(
                    inf.operation,
                    {"count": 0, "prompt_tokens": 0, "completion_tokens": 0,
                     "duration_ns": 0},
                )
                slot["count"] += 1
                slot["prompt_tokens"] += inf.prompt_tokens
                slot["completion_tokens"] += inf.completion_tokens
                slot["duration_ns"] += inf.total_duration_ns

            rate = (
                self.generations_accepted
                / self.instructions_submitted
                if self.instructions_submitted > 0
                else 0.0
            )
            rag_hit_rate = (
                self.rag_useful_queries / self.rag_total_queries
                if self.rag_total_queries > 0
                else 0.0
            )

            return {
                # Inferencia agregada
                "inferences": n,
                "total_prompt_tokens": total_prompt,
                "total_completion_tokens": total_completion,
                "total_tokens": total_tokens,
                "total_duration_seconds": round(total_duration / 1e9, 2),
                "avg_tokens_per_inference": (
                    round(total_tokens / n, 1) if n else 0.0
                ),
                # Desglose por operación
                "by_operation": by_op,
                # Eventos de sesión
                "instructions_submitted": self.instructions_submitted,
                "generations_accepted": self.generations_accepted,
                "generations_rejected": self.generations_rejected,
                "acceptance_rate": round(rate, 3),
                "cache_hits": self.cache_hits,
                "rag_total_queries": self.rag_total_queries,
                "rag_useful_queries": self.rag_useful_queries,
                "rag_hit_rate": round(rag_hit_rate, 3),
                "nmap_executions_ok": self.nmap_executions_ok,
                "nmap_executions_error": self.nmap_executions_error,
            }

    def reset(self) -> None:
        """Vacía el acumulador. Útil para tests y para benchmarks que
        ejecutan varias campañas en una sola sesión."""
        with self._lock:
            self.inferences.clear()
            self.instructions_submitted = 0
            self.generations_accepted = 0
            self.generations_rejected = 0
            self.cache_hits = 0
            self.rag_useful_queries = 0
            self.rag_total_queries = 0
            self.nmap_executions_ok = 0
            self.nmap_executions_error = 0


# Singleton de módulo. Las distintas partes del sistema lo importan
# desde aquí en lugar de crear instancias propias, lo que evita tener
# que pasarlo explícitamente por todas las capas.
_collector = TelemetryCollector()


def get_collector() -> TelemetryCollector:
    """Devuelve el colector global de telemetría."""
    return _collector
