#!/usr/bin/env python3
"""
adkit.py - Point d'entrée unique de la boîte à outils AD.

USAGE LÉGITIME UNIQUEMENT : cible autorisée (mission, lab, CTF).

Sous-commandes :
  enum        Pipeline d'énumération complet (nmap -> nxc -> bloodyAD ->
              bloodhound -> /etc/hosts -> plan d'exploitation).
  playbook    Lance un playbook d'attaque spécifique.
  list        Liste les playbooks disponibles.

Exemples :
  ./adkit.py enum 10.10.10.5 -d corp.local -u jdoe -p 'pass'
  ./adkit.py playbook quickwins 10.10.10.5 -d corp.local -u jdoe -p 'pass'
  ./adkit.py list
"""

import sys

from adkit.orchestrator import main as enum_main
from adkit.playbooks import PLAYBOOKS


USAGE = __doc__


def _print_playbooks():
    print("Playbooks disponibles :")
    for name, mod in PLAYBOOKS.items():
        doc = (mod.__doc__ or "").strip().splitlines()
        desc = doc[0] if doc else ""
        print(f"  {name:12s} {desc}")


def main():
    argv = sys.argv[1:]
    if not argv or argv[0] in ("-h", "--help"):
        print(USAGE)
        return

    command = argv[0]
    rest = argv[1:]

    if command == "enum":
        enum_main(rest)

    elif command == "list":
        _print_playbooks()

    elif command == "playbook":
        if not rest:
            print("Usage : adkit.py playbook <nom> [options]\n")
            _print_playbooks()
            sys.exit(1)
        name = rest[0]
        mod = PLAYBOOKS.get(name)
        if mod is None:
            print(f"Playbook inconnu : {name}\n")
            _print_playbooks()
            sys.exit(1)
        # Chaque playbook expose main(argv).
        mod.main(rest[1:])

    else:
        print(f"Commande inconnue : {command}\n")
        print(USAGE)
        sys.exit(1)


if __name__ == "__main__":
    main()
