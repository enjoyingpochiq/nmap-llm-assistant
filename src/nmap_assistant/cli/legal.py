"""Aviso legal y gestión de su aceptación (CU-05, RS-07).

El sistema muestra un aviso legal en el primer arranque informando de que
el escaneo de redes sin autorización puede constituir una infracción
legal. La aceptación queda registrada en un fichero de marca para no
repetirse en ejecuciones posteriores.
"""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

# Ruta del fichero de marca de aceptación. Se persiste en el volumen de
# configuración para sobrevivir a reinicios del contenedor.
DEFAULT_ACCEPTANCE_PATH = Path("/app/config/.legal_accepted")


# Texto íntegro del aviso legal. Se mantiene en el código (no en YAML)
# porque es un texto crítico que no debe poderse modificar fácilmente.
LEGAL_NOTICE_TEXT = """\
AVISO LEGAL — USO RESPONSABLE DE LA HERRAMIENTA

Este sistema permite la ejecución automatizada de la herramienta Nmap
para el análisis de redes. El uso de Nmap u otras herramientas de
escaneo de red contra sistemas o redes sobre los que no se dispone de
autorización explícita puede:

  · Constituir una infracción de la legislación nacional o internacional
    en materia de delitos informáticos (en España, los artículos 197 y
    siguientes del Código Penal sobre descubrimiento y revelación de
    secretos, así como la Ley 34/2002 LSSI-CE).

  · Vulnerar las políticas de uso aceptable de redes corporativas,
    académicas o públicas.

  · Ser detectado y bloqueado por sistemas de monitorización, con las
    consecuencias administrativas o legales correspondientes.

  · Generar tráfico que afecte la disponibilidad de servicios de
    terceros, especialmente con escaneos intensivos o agresivos.

USO ACEPTABLE

Sólo debe utilizar este sistema sobre:

  · Equipos y redes de su propiedad.
  · Redes en las que disponga de autorización explícita y por escrito.
  · Sistemas en los que tenga atribución profesional documentada
    (auditorías, evaluaciones contratadas, entornos de pruebas).

EXENCIÓN DE RESPONSABILIDAD

El usuario es el único responsable del uso que haga de esta
herramienta. Los autores y la institución académica que ampara este
proyecto no asumen responsabilidad alguna por los daños o
consecuencias derivados de un uso indebido.

Al continuar, declara haber leído y comprendido este aviso, y se
compromete a utilizar el sistema únicamente conforme al uso aceptable
descrito.
"""


class LegalNoticeManager:
    """Gestiona la aceptación del aviso legal.

    Args:
        path: Ruta del fichero de marca de aceptación. Si no se indica,
            se usa la ruta por defecto.
    """

    def __init__(self, path: Path | None = None) -> None:
        self.path = path or DEFAULT_ACCEPTANCE_PATH

    def is_accepted(self) -> bool:
        """True si la aceptación fue registrada previamente."""
        return self.path.exists()

    def record_acceptance(self) -> None:
        """Registra la aceptación con marca temporal UTC.

        El contenido del fichero es informativo: la sola existencia del
        fichero ya implica aceptación.
        """
        self.path.parent.mkdir(parents=True, exist_ok=True)
        timestamp = datetime.now(timezone.utc).isoformat()
        self.path.write_text(
            f"Aceptado el {timestamp}\n",
            encoding="utf-8",
        )

    def revoke_acceptance(self) -> None:
        """Elimina el registro de aceptación. Útil para tests."""
        if self.path.exists():
            self.path.unlink()
