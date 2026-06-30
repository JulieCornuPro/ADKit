#!/usr/bin/env python3
"""
adkit.crack - Helpers de reformatage de hashs pour le cassage offline.

Pour l'instant : conversion des hashs Werkzeug (Flask) PBKDF2 vers le format
hashcat mode 10900 (PBKDF2-HMAC-SHA256). Issu du writeup HTB Eighteen, où
l'app Flask Financial Planner stockait des hashs Werkzeug en base.

Format Werkzeug   : pbkdf2:sha256:<iter>$<salt>$<hash_hex>
Format hashcat    : sha256:<iter>:<salt_b64>:<hash_b64>   (mode 10900)
"""

import base64
import codecs
import re


_WERKZEUG_RE = re.compile(r"pbkdf2:sha256:(\d+)\$([^$]*)\$([0-9a-fA-F]+)")


def is_werkzeug_hash(s: str) -> bool:
    """True si la chaîne ressemble à un hash Werkzeug PBKDF2-SHA256."""
    return bool(_WERKZEUG_RE.search(s.strip()))


def werkzeug_to_hashcat(werkzeug_hash: str) -> str | None:
    """
    Convertit un hash Werkzeug 'pbkdf2:sha256:ITER$SALT$HEX' vers le format
    hashcat 10900 'sha256:ITER:SALT_B64:HASH_B64'. Retourne None si le format
    n'est pas reconnu.

    Le sel est encodé en base64 tel quel (string), le hash hex est d'abord
    décodé en octets puis ré-encodé en base64 — exactement comme le script
    werkzeug_to_hashcat.py du writeup.
    """
    m = _WERKZEUG_RE.search(werkzeug_hash.strip())
    if not m:
        return None
    iterations, salt, hash_hex = m.group(1), m.group(2), m.group(3)
    salt_b64 = base64.b64encode(salt.encode()).decode()
    try:
        hash_b64 = base64.b64encode(codecs.decode(hash_hex, "hex")).decode()
    except (ValueError, codecs.Error):
        return None
    return f"sha256:{iterations}:{salt_b64}:{hash_b64}"


def hashcat_hint(reformatted: str) -> str:
    """Renvoie la commande hashcat suggérée pour un hash reformaté 10900."""
    return (f"hashcat -m 10900 '{reformatted}' "
            f"/usr/share/wordlists/rockyou.txt")
