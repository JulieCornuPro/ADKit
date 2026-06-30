#!/usr/bin/env python3
"""
adkit.auth - Authentification & résolution réseau partagées.

Regroupe : traduction des credentials en flags par outil (nxc/bloodyAD),
préfixe faketime synchronisé sur l'horloge du DC (anti clock-skew Kerberos),
et extraction des noms d'hôtes/FQDN depuis les sorties déjà collectées.
"""

import re
import shutil
import subprocess
from pathlib import Path

from .core import Runner


# --- Credentials -----------------------------------------------------

def _creds_to_nxc(creds: dict) -> list[str]:
    args = []
    if creds.get("username"):
        args += ["-u", creds["username"]]
    if creds.get("password"):
        args += ["-p", creds["password"]]
    elif creds.get("hash"):
        args += ["-H", creds["hash"]]
    if creds.get("kerberos"):
        args += ["-k"]
    return args


def _creds_to_bloodyad(creds: dict) -> list[str]:
    args = []
    if creds.get("username"):
        args += ["-u", creds["username"]]
    if creds.get("password"):
        args += ["-p", creds["password"]]
    elif creds.get("hash"):
        # BloodyAD accepte le format LM:NT ou :NT via -p
        args += ["-p", creds["hash"]]
    if creds.get("kerberos"):
        args += ["-k"]
    return args


# --- faketime (anti clock-skew Kerberos) -----------------------------

def _faketime_prefix(target: str, runner: Runner) -> list[str]:
    """
    Construit le préfixe faketime synchronisé sur l'horloge du DC.
    Indispensable pour Kerberos quand l'attaquant n'est pas synchro avec le
    domaine (KRB_AP_ERR_SKEW). Équivalent de :
        faketime "$(ntpdate -q <target> | cut -d ' ' -f 1,2)" <cmd>

    Retourne [] si ntpdate/faketime indisponibles ou si l'heure n'a pu être
    récupérée : la commande tournera alors sans faketime (dégradation propre).
    """
    if not (shutil.which("faketime") and shutil.which("ntpdate")):
        runner._log("FAKETIME : faketime ou ntpdate absent -> commande sans "
                    "synchro d'horloge.")
        return []
    try:
        proc = subprocess.run(
            ["ntpdate", "-q", target],
            capture_output=True, text=True, timeout=30,
        )
    except (subprocess.TimeoutExpired, FileNotFoundError):
        runner._log("FAKETIME : ntpdate -q a échoué -> commande sans synchro.")
        return []

    # ntpdate -q affiche typiquement : "2026-06-29 09:12:34.123456 (+0100) ..."
    # On reproduit `cut -d ' ' -f 1,2` : on garde date + heure.
    first_line = (proc.stdout.strip().splitlines() or [""])[0]
    fields = first_line.split(" ")
    if len(fields) < 2 or not fields[0]:
        runner._log("FAKETIME : sortie ntpdate inattendue -> commande sans synchro.")
        return []
    clock = f"{fields[0]} {fields[1]}"
    runner._log(f"FAKETIME : horloge DC = '{clock}'")
    return ["faketime", clock]

# --- Résolution FQDN / IP --------------------------------------------

def _looks_like_ip(value: str) -> bool:
    """True si la chaîne ressemble à une IPv4 (heuristique simple)."""
    parts = value.split(".")
    return len(parts) == 4 and all(p.isdigit() and 0 <= int(p) <= 255
                                   for p in parts)


def _best_dc_fqdn(runner: Runner, target: str, domain: str) -> str:
    """
    Cherche un FQDN de DC dans les sorties déjà collectées (réutilise le
    parsing de l'étape /etc/hosts). À défaut, retombe sur la cible.
    """
    try:
        names = _gather_names(runner, domain)
    except Exception:
        names = set()
    # On privilégie un FQDN qui contient le domaine.
    for n in sorted(names):
        if domain and n.endswith(domain.lower()) and n != domain.lower():
            return n
    return target

# --- Extraction des noms d'hôtes depuis les sorties ------------------

_HOST_PATTERNS = [
    re.compile(r"FQDN:\s*([A-Za-z0-9._-]+)", re.IGNORECASE),
    re.compile(r"dnsHostName:\s*([A-Za-z0-9._-]+)", re.IGNORECASE),
    re.compile(r"Computer name:\s*([A-Za-z0-9._-]+)", re.IGNORECASE),
]
_NAME_PATTERN = re.compile(r"\(name:([A-Za-z0-9._-]+)\)", re.IGNORECASE)
_DOMAIN_PATTERNS = [
    re.compile(r"Domain name:\s*([A-Za-z0-9._-]+)", re.IGNORECASE),
    re.compile(r"\(domain:([A-Za-z0-9._-]+)\)", re.IGNORECASE),
]


def _gather_names(runner: Runner, domain: str) -> set[str]:
    """
    Parcourt les fichiers .out déjà produits (nmap, nxc) et en extrait
    tous les noms d'hôtes/FQDN exploitables pour /etc/hosts.
    Ne lance aucune commande réseau : purement local.
    """
    names: set[str] = set()
    fqdns: set[str] = set()
    short_names: set[str] = set()
    domains: set[str] = set()
    if domain:
        domains.add(domain.lower())

    for out_file in runner.outdir.glob("*.out"):
        try:
            text = out_file.read_text(errors="ignore")
        except OSError:
            continue

        for pat in _HOST_PATTERNS:
            for m in pat.findall(text):
                val = m.strip().lower().rstrip(".")
                if "." in val:
                    fqdns.add(val)
                else:
                    short_names.add(val)
        for m in _NAME_PATTERN.findall(text):
            short_names.add(m.strip().lower())
        for pat in _DOMAIN_PATTERNS:
            for m in pat.findall(text):
                domains.add(m.strip().lower().rstrip("."))

    names.update(fqdns)
    # Reconstituer un FQDN à partir d'un nom court + domaine connu
    for short in short_names:
        names.add(short)
        for dom in domains:
            if "." in dom:
                names.add(f"{short}.{dom}")
    # Le domaine lui-même résout souvent vers le DC (utile pour LDAP/Kerberos)
    names.update(d for d in domains if "." in d)
    return names
