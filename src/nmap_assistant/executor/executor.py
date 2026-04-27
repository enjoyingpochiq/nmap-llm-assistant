"""Ejecutor de comandos Nmap.

En la iteración 2 implementa la ejecución básica del comando ya validado y
la captura estructurada de su salida. La interrupción segura del escaneo
(RF-11) se implementa de forma rudimentaria mediante señales; se completará
en la iteración 6 con manejo robusto de KeyboardInterrupt desde la CLI.

Decisión de diseño: se utiliza ``subprocess`` directamente en lugar de
``python-nmap``. Aunque python-nmap simplifica el parseo del XML de
salida, expone peor el control sobre el proceso (timeouts, terminación
limpia, captura de stderr). Como en esta iteración nos interesa la salida
bruta para mostrarla al usuario, subprocess es suficiente.
"""

from __future__ import annotations

import signal
import subprocess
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
        stderr: Salida de error (mensajes de Nmap o avisos).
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
    """

    def __init__(self, default_timeout: float = 300.0) -> None:
        self.default_timeout = default_timeout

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
            # start_new_session=True crea un grupo de procesos propio, lo que
            # permite enviar SIGTERM a todo el árbol si hay que cancelar.
            proc = subprocess.run(  # noqa: S603 — argv ya validado por CommandValidator
                argv,
                capture_output=True,
                text=True,
                timeout=effective_timeout,
                check=False,
                start_new_session=True,
            )
        except FileNotFoundError as e:
            raise ExecutionError(
                "El binario 'nmap' no se encuentra en el PATH del contenedor."
            ) from e
        except subprocess.TimeoutExpired as e:
            return ExecutionResult(
                command=command_str,
                argv=argv,
                return_code=-signal.SIGTERM,
                stdout=e.stdout.decode() if isinstance(e.stdout, bytes) else (e.stdout or ""),
                stderr=e.stderr.decode() if isinstance(e.stderr, bytes) else (e.stderr or ""),
                timed_out=True,
            )
        except KeyboardInterrupt:
            # Manejo rudimentario de RF-11; se mejorará en iteración 6.
            return ExecutionResult(
                command=command_str,
                argv=argv,
                return_code=-signal.SIGINT,
                stdout="",
                stderr="Ejecución interrumpida por el usuario.",
                was_interrupted=True,
            )

        return ExecutionResult(
            command=command_str,
            argv=argv,
            return_code=proc.returncode,
            stdout=proc.stdout or "",
            stderr=proc.stderr or "",
        )
