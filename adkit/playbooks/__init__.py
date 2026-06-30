"""
adkit.playbooks - playbooks d'attaque spécifiques.

Chaque playbook est un module autonome exposant une fonction main(argv).
Pour en ajouter un : créer playbooks/<nom>.py avec une fonction
main(argv: list[str]), puis l'enregistrer dans PLAYBOOKS ci-dessous.
"""

from . import quickwins
from . import adcs
from . import mssql
from . import badsuccessor

# Registre des playbooks disponibles : nom CLI -> module.
# Le point d'entrée adkit.py s'appuie dessus pour le dispatch.
PLAYBOOKS = {
    "quickwins": quickwins,
    "adcs": adcs,
    "mssql": mssql,
    "badsuccessor": badsuccessor,
}
