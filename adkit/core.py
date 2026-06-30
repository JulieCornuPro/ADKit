#!/usr/bin/env python3
"""
adkit.core - Infrastructure partagée : exécution loggée (Runner) et moteur
de mise en évidence des findings (highlights).

Utilisé par l'orchestrateur d'énumération et par tous les playbooks.
"""

import shlex
import subprocess
from datetime import datetime
from pathlib import Path
import re


# Moteur de "highlights" : repère dans les sorties ce qui mérite attention,
# pour éviter d'avoir à ouvrir chaque .out manuellement.
# Chaque règle : (label, sévérité, regex, indice d'exploitation).
# Sévérités : "high" (gain direct / creds / chemin d'escalade),
#             "med"  (piste sérieuse), "info" (contexte utile).
# Facile à enrichir : ajoute une ligne au tableau.
# ---------------------------------------------------------------------------

HIGHLIGHT_RULES = [
    # --- Credentials / secrets en clair ---------------------------------
    ("Hash kerberoast récupéré", "high",
     re.compile(r"\$krb5tgs\$", re.I),
     "Crack offline avec hashcat -m 13100"),
    ("Hash AS-REP récupéré", "high",
     re.compile(r"\$krb5asrep\$", re.I),
     "Crack offline avec hashcat -m 18200"),
    ("Mot de passe / secret en clair", "high",
     re.compile(r"(password|pwd|secret)\s*[:=]\s*\S+", re.I),
     "Tester en réutilisation (spray) sur les autres services"),

    # --- NetExec : succès d'auth & privilèges ---------------------------
    ("Authentification réussie (NXC)", "high",
     re.compile(r"\[\+\]"),
     "Creds valides : élargir l'accès, énumérer plus loin"),
    ("Accès privilégié (Pwn3d)", "high",
     re.compile(r"Pwn3d!", re.I),
     "Admin local : dump SAM/LSA, lateral movement"),
    ("Signing SMB non requis", "med",
     re.compile(r"signing\s*[:=]?\s*False", re.I),
     "Relais NTLM possible (ntlmrelayx)"),

    # --- BloodyAD : droits exploitables ---------------------------------
    ("Droit GenericAll", "high",
     re.compile(r"\bGenericAll\b", re.I),
     "Contrôle total : reset password / shadow creds / ajout membre"),
    ("Droit GenericWrite / WriteProperty", "high",
     re.compile(r"\bGeneric[_ ]?Write\b|\bWriteProperty\b", re.I),
     "Targeted Kerberoast, shadow creds, ou logon script"),
    ("Droit WriteOwner", "high",
     re.compile(r"\bWriteOwner\b", re.I),
     "Se rendre owner puis octroyer GenericAll"),
    ("Droit WriteDacl", "high",
     re.compile(r"\bWriteDacl\b", re.I),
     "Réécrire l'ACL pour s'octroyer les droits voulus"),
    ("Délégation (RBCD / SPN)", "med",
     re.compile(r"msDS-AllowedToActOnBehalf|servicePrincipalName", re.I),
     "RBCD ou abus de délégation"),

    # --- Quick-wins : ADCS / LAPS / gMSA / délégation -------------------
    ("Template ADCS vulnérable (ESC)", "high",
     re.compile(r"\bESC\d+\b|is vulnerable", re.I),
     "Exploite avec certipy (req puis auth -pfx)"),
    # --- Tirées de HTB Eighteen -----------------------------------------
    ("Hash Werkzeug PBKDF2 (Flask)", "high",
     re.compile(r"pbkdf2:sha256:\d+\$", re.I),
     "Reformate puis crack : hashcat -m 10900"),
    ("DC Windows Server 2025 (BadSuccessor)", "high",
     re.compile(r"Server 2025|Windows2025Domain|Windows2025Forest", re.I),
     "Condition BadSuccessor : check CreateChild sur OU (-M badsuccessor)"),
    ("Droit IMPERSONATE MSSQL", "high",
     re.compile(r"\bIMPERSONATE\b", re.I),
     "exec_as_login <grantor> pour suivre la chaîne d'impersonation"),
    ("dMSA créé (BadSuccessor)", "high",
     re.compile(r"dMSA '.*' created|Migration state: 2", re.I),
     "Ticket dMSA -> --use-kcache puis --ntds"),
    ("LAPS lisible", "high",
     re.compile(r"ms-?Mcs-?AdmPwd|LAPS.*password|readLAPSpassword", re.I),
     "Admin local en clair : lecture directe"),
    ("gMSA lisible", "high",
     re.compile(r"msDS-ManagedPassword|gMSA.*NTLM|_gmsa", re.I),
     "Récupère le hash NT du compte de service"),
    ("MachineAccountQuota > 0", "med",
     re.compile(r"MachineAccountQuota:\s*[1-9]|MAQ:\s*[1-9]", re.I),
     "Création de compte machine possible (RBCD)"),
    ("Délégation détectée", "med",
     re.compile(r"unconstrained|constrained delegation|allowedtodelegate", re.I),
     "Abus de délégation possible (S4U / TGT)"),
    ("Coercion possible (PetitPotam)", "med",
     re.compile(r"VULNERABLE.*petitpotam|petitpotam.*vulnerable", re.I),
     "Coerce le DC vers un relais NTLM (ADCS ESC8)"),

    # --- Comptes / config à risque --------------------------------------
    ("Pré-auth Kerberos désactivée", "med",
     re.compile(r"DONT_REQ_PREAUTH|UF_DONT_REQUIRE_PREAUTH", re.I),
     "AS-REP roasting sur ce compte"),
    ("Password policy faible", "info",
     re.compile(r"DONT_EXPIRE_PASSWD|PASSWD_NOTREQD", re.I),
     "Compte potentiellement faible / legacy"),
    ("Partage accessible en écriture", "med",
     re.compile(r"\bWRITE\b", re.I),
     "Écriture sur share : dépôt de payload, fichiers sensibles"),
]

# Erreurs fréquentes qu'on veut signaler comme "à corriger" (pas des findings).
DIAGNOSTIC_RULES = [
    ("Décalage d'horloge Kerberos",
     re.compile(r"KRB_AP_ERR_SKEW|clock skew", re.I),
     "Active faketime / vérifie la synchro NTP avec le DC"),
    ("Erreur d'authentification",
     re.compile(r"STATUS_LOGON_FAILURE|invalid credentials", re.I),
     "Vérifie user/mot de passe/hash/domaine"),
    ("Nom DNS/FQDN requis (Kerberos)",
     re.compile(r"requires? the target host|hostname", re.I),
     "Utilise le FQDN (voir étape /etc/hosts)"),
]


# ---------------------------------------------------------------------------
# Infrastructure : logging, exécution, organisation des sorties
# ---------------------------------------------------------------------------

class Runner:
    """Exécute des commandes shell en loggant tout pour la repro/le rapport."""

    def __init__(self, outdir: Path, verbose: bool = True,
                 assume_yes: bool = False):
        self.outdir = outdir
        self.verbose = verbose
        self.assume_yes = assume_yes   # bypass des confirmations (--yes)
        self.logfile = outdir / "commands.log"
        self.outdir.mkdir(parents=True, exist_ok=True)
        # Accumule les findings repérés au fil des étapes.
        self.highlights = []   # liste de dicts {stage, label, severity, hint, sample}
        self.diagnostics = []  # problèmes techniques (skew, auth...) à corriger

    def _scan_output(self, name: str, text: str):
        """
        Passe la sortie d'une étape au crible des règles et accumule les
        findings. On ne garde qu'un échantillon de ligne par finding pour
        rester lisible (le détail complet reste dans le .out).
        """
        if not text:
            return
        lines = text.splitlines()

        for label, severity, regex, hint in HIGHLIGHT_RULES:
            matched = [ln.strip() for ln in lines if regex.search(ln)]
            if matched:
                self.highlights.append({
                    "stage": name,
                    "label": label,
                    "severity": severity,
                    "hint": hint,
                    "count": len(matched),
                    "sample": matched[0][:200],
                })

        for label, regex, fix in DIAGNOSTIC_RULES:
            if any(regex.search(ln) for ln in lines):
                self.diagnostics.append({
                    "stage": name, "label": label, "fix": fix,
                })

    def _log(self, line: str):
        ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        with self.logfile.open("a") as f:
            f.write(f"[{ts}] {line}\n")
        if self.verbose:
            print(f"[{ts}] {line}")

    def run(self, cmd: list[str], name: str, timeout: int = 600,
            cwd: Path = None) -> dict:
        """
        Lance une commande, capture stdout/stderr dans des fichiers dédiés.
        Retourne un dict de métadonnées (pas de parsing ici, c'est le rôle
        des modules au-dessus).
        cwd : répertoire d'exécution (utile pour les outils qui écrivent
              leurs fichiers dans le dossier courant, ex. bloodhound-python).
        """
        printable = " ".join(shlex.quote(c) for c in cmd)
        self._log(f"RUN [{name}] {printable}")

        stdout_path = self.outdir / f"{name}.out"
        stderr_path = self.outdir / f"{name}.err"

        try:
            proc = subprocess.run(
                cmd, capture_output=True, text=True, timeout=timeout,
                cwd=str(cwd) if cwd else None,
            )
        except subprocess.TimeoutExpired:
            self._log(f"TIMEOUT [{name}] après {timeout}s")
            return {"name": name, "status": "timeout", "cmd": printable}
        except FileNotFoundError:
            self._log(f"INTROUVABLE [{name}] binaire absent : {cmd[0]}")
            return {"name": name, "status": "missing_binary", "cmd": printable}

        stdout_path.write_text(proc.stdout)
        stderr_path.write_text(proc.stderr)
        self._log(f"DONE [{name}] rc={proc.returncode} "
                  f"(stdout={stdout_path.name}, stderr={stderr_path.name})")

        # Analyse immédiate : on scanne stdout ET stderr (les erreurs Kerberos
        # type clock skew tombent souvent sur stderr).
        self._scan_output(name, proc.stdout)
        self._scan_output(name, proc.stderr)

        return {
            "name": name,
            "status": "ok",
            "returncode": proc.returncode,
            "cmd": printable,
            "stdout_file": str(stdout_path),
            "stderr_file": str(stderr_path),
            "stdout": proc.stdout,
        }

    def run_confirmed(self, cmd: list[str], name: str, action_desc: str,
                      danger: str = "med", timeout: int = 600,
                      cwd: Path = None) -> dict:
        """
        Exécution AVEC garde-fou : décrit l'action, affiche la commande exacte,
        et demande une confirmation explicite avant de lancer. Pensé pour les
        playbooks offensifs (écritures AD, demandes de cert, réécriture de
        template) où chaque action a un impact réel.

        - Si self.assume_yes est vrai (flag --yes), exécute sans demander mais
          le logue clairement.
        - danger : 'low' / 'med' / 'high' — affiché pour aider la décision.
        - Réponse attendue : 'y'/'yes'/'o'/'oui'. Tout le reste => skip.

        Retourne le dict de run() si exécuté, sinon un statut 'skipped'.
        """
        printable = " ".join(shlex.quote(c) for c in cmd)
        marks = {"low": "[discret]", "med": "[modéré]", "high": "[BRUYANT]"}
        mark = marks.get(danger, "")

        print(f"\n{'─' * 64}")
        print(f"  ACTION {mark} : {action_desc}")
        print(f"  $ {printable}")
        print(f"{'─' * 64}")

        if getattr(self, "assume_yes", False):
            self._log(f"CONFIRM [{name}] auto-approuvé (--yes) : {action_desc}")
            print("  [--yes] exécution automatique.")
            return self.run(cmd, name=name, timeout=timeout, cwd=cwd)

        try:
            answer = input("  Exécuter cette action ? [y/N] ").strip().lower()
        except (EOFError, KeyboardInterrupt):
            print()
            answer = ""

        if answer in ("y", "yes", "o", "oui"):
            self._log(f"CONFIRM [{name}] approuvé par l'opérateur : {action_desc}")
            return self.run(cmd, name=name, timeout=timeout, cwd=cwd)

        self._log(f"CONFIRM [{name}] refusé/sauté par l'opérateur.")
        print("  Action ignorée.")
        return {"name": name, "status": "skipped", "cmd": printable}

    def report(self):
        """
        Affiche en fin de run un récap trié de ce qui mérite attention,
        et l'écrit dans highlights.txt. Évite d'ouvrir chaque .out à la main.
        """
        order = {"high": 0, "med": 1, "info": 2}
        marks = {"high": "[!!]", "med": "[!]", "info": "[i]"}
        ranked = sorted(self.highlights, key=lambda h: order.get(h["severity"], 9))

        lines = []
        lines.append("=" * 64)
        lines.append("  HIGHLIGHTS — éléments à creuser en priorité")
        lines.append("=" * 64)
        if not ranked:
            lines.append("Aucun finding automatique. Vérifie les .out manuellement.")
        for h in ranked:
            mark = marks.get(h["severity"], "[?]")
            lines.append(f"{mark} {h['label']}  (étape: {h['stage']}, "
                         f"x{h['count']})")
            lines.append(f"     → {h['hint']}")
            lines.append(f"     ex: {h['sample']}")

        if self.diagnostics:
            lines.append("")
            lines.append("-" * 64)
            lines.append("  DIAGNOSTICS — à corriger pour de meilleurs résultats")
            lines.append("-" * 64)
            seen = set()
            for d in self.diagnostics:
                key = (d["label"], d["stage"])
                if key in seen:
                    continue
                seen.add(key)
                lines.append(f"[fix] {d['label']} (étape: {d['stage']})")
                lines.append(f"     → {d['fix']}")

        report_text = "\n".join(lines)
        (self.outdir / "highlights.txt").write_text(report_text + "\n")
        print("\n" + report_text)
        return report_text

