#!/usr/bin/env python3
"""
adkit.orchestrator - Pipeline d'énumération AD complet.

Enchaîne les stages d'énumération, gère /etc/hosts et le plan d'exploitation,
puis affiche le récap des highlights. Conçu pour être lancé via le point
d'entrée `adkit.py enum`.
"""

import argparse
import json
from datetime import datetime
from pathlib import Path

from .core import Runner
from .enum import (
    stage_nmap,
    stage_netexec_smb,
    stage_netexec_ldap,
    stage_bloodyad_writable,
    stage_bloodyad_dnsdump,
    stage_bloodhound,
    stage_etc_hosts,
    stage_exploit_plan,
)


ENUM_STAGES = [
    ("nmap",              stage_nmap,               False, False, False),
    ("nxc_smb",           stage_netexec_smb,        True,  False, False),
    ("nxc_ldap",          stage_netexec_ldap,       True,  True,  False),
    ("bloodyad_writable", stage_bloodyad_writable,  True,  True,  True),
    ("bloodyad_dnsdump",  stage_bloodyad_dnsdump,   True,  True,  True),
    ("bloodhound",        stage_bloodhound,         True,  True,  True),
]


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Orchestrateur d'énumération AD (nmap/netexec/bloodyad)."
    )
    parser.add_argument("target", help="IP ou hostname du DC / cible")
    parser.add_argument("-d", "--domain", default="", help="Nom de domaine FQDN")
    parser.add_argument("-u", "--username", default="", help="Utilisateur")
    parser.add_argument("-p", "--password", default="", help="Mot de passe")
    parser.add_argument("-H", "--hash", default="", help="Hash NT (LM:NT ou :NT)")
    parser.add_argument("-k", "--kerberos", action="store_true",
                        help="Authentification Kerberos")
    parser.add_argument("-o", "--outdir", default="",
                        help="Dossier de sortie (défaut: ./loot_<target>_<ts>)")
    parser.add_argument("--only", nargs="*", default=None,
                        help="Ne lancer que ces étapes (par clé)")
    parser.add_argument("--skip", nargs="*", default=[],
                        help="Étapes à ignorer (par clé)")
    parser.add_argument("--write-hosts", action="store_true",
                        help="Ajouter réellement les noms découverts à /etc/hosts "
                             "(sinon : dry-run dans hosts_entry.txt). Nécessite root.")
    parser.add_argument("--no-hosts", action="store_true",
                        help="Désactiver complètement l'étape /etc/hosts")
    args = parser.parse_args(argv)

    creds = {
        "username": args.username,
        "password": args.password,
        "hash": args.hash,
        "kerberos": args.kerberos,
    }
    has_creds = bool(args.username and (args.password or args.hash or args.kerberos))

    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    outdir = Path(args.outdir) if args.outdir else Path(f"loot_{args.target}_{ts}")
    # Résolution en absolu : indispensable pour que les outils lancés avec un
    # cwd différent (ex. bloodhound-python qui écrit son zip dans le cwd)
    # déposent bien leurs fichiers dans le dossier de loot, pas ailleurs.
    outdir = outdir.resolve()
    runner = Runner(outdir)

    runner._log(f"=== Session d'énumération sur {args.target} (domain={args.domain}) ===")
    if not has_creds:
        runner._log("Aucun credential fourni -> seules les étapes sans auth tourneront.")

    summary = []
    for key, func, takes_creds, requires_creds, takes_domain in ENUM_STAGES:
        if args.only and key not in args.only:
            continue
        if key in args.skip:
            runner._log(f"SKIP [{key}] (demandé)")
            continue
        if requires_creds and not has_creds:
            runner._log(f"SKIP [{key}] (nécessite des credentials)")
            continue
        if takes_domain and not args.domain:
            runner._log(f"SKIP [{key}] (nécessite un domaine)")
            continue

        # Appel adapté à la signature de chaque module
        if takes_domain:
            result = func(runner, args.target, creds, args.domain)
        elif takes_creds:
            result = func(runner, args.target, creds)
        else:
            result = func(runner, args.target)
        summary.append(result)

    # Étape /etc/hosts : dépend des sorties précédentes, donc lancée en dernier.
    # Respecte --only/--skip via la clé "etc_hosts".
    run_hosts = not args.no_hosts
    if args.only and "etc_hosts" not in args.only:
        run_hosts = False
    if "etc_hosts" in args.skip:
        run_hosts = False
    if run_hosts:
        result = stage_etc_hosts(runner, args.target, args.domain,
                                 apply_changes=args.write_hosts)
        summary.append(result)

    # Étape exploit_plan : dépend de bloodyad_writable.out + d'un domaine/creds.
    # Génère un plan d'abus BloodyAD sans rien exécuter. Respecte --only/--skip.
    run_plan = has_creds and args.domain
    if args.only and "exploit_plan" not in args.only:
        run_plan = False
    if "exploit_plan" in args.skip:
        run_plan = False
    if run_plan:
        result = stage_exploit_plan(runner, args.target, creds, args.domain)
        summary.append(result)

    # Récap machine-readable pour chaîner d'autres outils / playbooks ensuite
    summary_path = outdir / "summary.json"
    summary_path.write_text(json.dumps(
        [{k: v for k, v in s.items() if k != "stdout"} for s in summary],
        indent=2
    ))
    runner._log(f"=== Terminé. Récap : {summary_path} ===")
    runner.report()
    print(f"\n[+] Résultats dans : {outdir.resolve()}")


