"""Ejecutor de comandos Nmap.

Implementa la ejecución del comando ya validado y la captura estructurada
de su salida. Cumple RF-11 mediante un manejo robusto de la interrupción:

- Cuando el usuario pulsa Ctrl+C durante un escaneo, se envía SIGTERM
  al grupo de procesos de Nmap. Si tras un breve plazo Nmap no termina,
  se envía SIGKILL.
- La salida parcial que Nmap haya producido hasta el momento de la
  interrupción se conserva y se devuelve al orquestador, de modo que el
  usuario no pierda información ya descubierta.

Decisión de diseño: se utiliza ``subprocess.Popen`` directamente en
lugar de ``python-nmap``. Aunque python-nmap simplifica el parseo del
XML de salida, expone peor el control sobre el proceso: terminación
limpia, captura de stderr y manejo de timeouts. Como ya disponemos de
nuestro propio parser ligero (``executor/parser.py``), subprocess
proporciona el control necesario sin dependencias adicionales.
"""

from __future__ import annotations

import os
import signal
import subprocess
import threading
from dataclasses import dataclass


class ExecutionError(Exception):
    """Error durante la ejecución del comando Nmap."""


@dataclass(frozen=True)
class ExecutionResult:
    """Resultado de la ejecución de un comando Nmap.

    Attributes:
        command: Comando completo ejecutado.
        argv: Lista de argumentos efectivos.
        return_code: Código de salida del proceso Nmap.
        stdout: Salida estándar (texto bruto del informe Nmap).
        stderr: Salida de error.
        was_interrupted: True si la ejecución fue cancelada por el usuario
            (RF-11). En ese caso, stdout puede contener datos parciales.
        timed_out: True si la ejecución superó el timeout.
    """

    command: str
    argv: list[str]
    return_code: int
    stdout: str
    stderr: str
    was_interrupted: bool = False
    timed_out: bool = False

    @property
    def succeeded(self) -> bool:
        """True si el escaneo terminó con código 0 y sin interrupción."""
        return (
            self.return_code == 0
            and not self.was_interrupted
            and not self.timed_out
        )


class NmapExecutor:
    """Ejecutor de comandos Nmap mediante subprocess.

    Args:
        default_timeout: Timeout por defecto en segundos. Puede sobrescribirse
            en cada llamada a ``execute``.
        graceful_termination_seconds: Tiempo que se concede a Nmap para
            terminar limpiamente tras enviarle SIGTERM antes de recurrir
            a SIGKILL. RF-11 requiere preservar resultados parciales,
            que Nmap escupe por stdout al recibir SIGTERM.
    """

    def __init__(
        self,
        default_timeout: float = 600.0,
        graceful_termination_seconds: float = 5.0,
    ) -> None:
        self.default_timeout = default_timeout
        self.graceful_termination_seconds = graceful_termination_seconds

    def execute(
        self,
        argv: list[str],
        timeout: float | None = None,
    ) -> ExecutionResult:
        """Ejecuta el comando Nmap dado.

        Args:
            argv: Lista de argumentos previamente validada (debe empezar
                por ``nmap``).
            timeout: Timeout en segundos. Si es None, usa default_timeout.

        Returns:
            ExecutionResult con la salida y metadatos de la ejecución.

        Raises:
            ExecutionError: Si el binario nmap no se encuentra en el PATH.
        """
        if not argv or argv[0] != "nmap":
            raise ExecutionError(
                "El ejecutor sólo acepta comandos que empiecen por 'nmap'."
            )

        effective_timeout = timeout if timeout is not None else self.default_timeout
        command_str = " ".join(argv)

        try:
            # start_new_session=True crea un grupo de procesos propio,
            # lo que permite enviar señales a todo el árbol con
            # os.killpg() y capturarlas si el usuario interrumpe la
            # CLI.
            proc = subprocess.Popen(
                argv,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                start_new_session=True,
            )
        except FileNotFoundError as e:
            raise ExecutionError(
                "El binario 'nmap' no se encuentra en el PATH del contenedor."
            ) from e

        # ── Esperar al proceso, gestionando interrupción y timeout ──
        try:
            try:
                stdout, stderr = proc.communicate(timeout=effective_timeout)
                return ExecutionResult(
                    command=command_str,
                    argv=argv,
                    return_code=proc.returncode,
                    stdout=stdout or "",
                    stderr=stderr or "",
                )
            except subprocess.TimeoutExpired:
                stdout, stderr = self._terminate_and_collect(proc)
                return ExecutionResult(
                    command=command_str,
                    argv=argv,
                    return_code=-signal.SIGTERM,
                    stdout=stdout,
                    stderr=stderr,
                    timed_out=True,
                )
            except KeyboardInterrupt:
                # RF-11: el usuario ha pulsado Ctrl+C. Terminamos Nmap
                # limpiamente para que escupa los resultados parciales y
                # los devolvemos al orquestador.
                stdout, stderr = self._terminate_and_collect(proc)
                return ExecutionResult(
                    command=command_str,
                    argv=argv,
                    return_code=-signal.SIGINT,
                    stdout=stdout,
                    stderr=stderr,
                    was_interrupted=True,
                )
        finally:
            # Salvaguarda: si una excepción no contemplada (p.ej. OSError
            # al leer las pipes, MemoryError) escapa de los handlers
            # anteriores, evitamos que el proceso de Nmap quede huérfano.
            # En el camino feliz proc.poll() devuelve el código de retorno
            # y este bloque no hace nada.
            if proc.poll() is None:
                try:
                    self._terminate_and_collect(proc)
                except Exception:  # noqa: BLE001
                    pass

    # ─── Terminación segura ──────────────────────────────────
    def _terminate_and_collect(
        self, proc: subprocess.Popen
    ) -> tuple[str, str]:
        """Envía SIGTERM al grupo de procesos y recoge la salida.

        Si Nmap no termina en ``graceful_termination_seconds``, se envía
        SIGKILL. Tanto Nmap como sus hijos se interrumpen porque el
        proceso se lanzó con ``start_new_session=True``.
        """
        # Lanzar la lectura de pipes en un hilo aparte para no bloquear
        # mientras esperamos a que Nmap termine.
        collected: dict[str, str] = {"stdout": "", "stderr": ""}

        def _drain() -> None:
            try:
                out, err = proc.communicate()
            except Exception:
                return
            collected["stdout"] = out or ""
            collected["stderr"] = err or ""

        try:
            os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
        except (ProcessLookupError, PermissionError):
            # El proceso ya había terminado, o no podemos señalarlo.
            pass

        drainer = threading.Thread(target=_drain, daemon=True)
        drainer.start()
        drainer.join(timeout=self.graceful_termination_seconds)

        # Si todavía sigue vivo, mano dura.
        if proc.poll() is None:
            try:
                os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
            except (ProcessLookupError, PermissionError):
                pass
            drainer.join(timeout=2.0)

        return collected["stdout"], collected["stderr"]
