"""Appels système bas niveau (processus externes, privilèges, interfaces).

C'est la seule couche qui « parle » à airmon-ng, iw, hashcat, etc. Isoler ces
appels ici rend le code métier lisible et testable (on peut les simuler).
"""
import os
import re
import shutil
import subprocess

from . import config


def run(cmd, timeout=None, check=False):
    """Exécute une commande et renvoie le CompletedProcess (stdout/stderr capturés)."""
    return subprocess.run(
        cmd, capture_output=True, text=True, timeout=timeout, check=check
    )


def is_root():
    return os.geteuid() == 0


def missing_tools():
    """Outils requis absents du PATH."""
    return [t for t in config.REQUIRED_TOOLS if shutil.which(t) is None]


def has_cracker():
    return bool(shutil.which("hashcat") or shutil.which("aircrack-ng"))


def has_hashcat():
    return shutil.which("hashcat") is not None


def list_interfaces():
    out = run(["iw", "dev"]).stdout
    return re.findall(r"Interface\s+(\S+)", out)


def start_monitor(phys_iface):
    """Tue les process concurrents, passe l'interface en mode moniteur.

    Renvoie le nom de l'interface moniteur, ou lève RuntimeError si elle
    n'a pas pu être créée (chipset non supporté, par exemple).
    """
    run(["airmon-ng", "check", "kill"])
    run(["airmon-ng", "start", phys_iface])

    out = run(["iw", "dev"]).stdout
    mons = re.findall(r"Interface\s+(\S*mon\S*)", out)
    mon_iface = mons[0] if mons else phys_iface + "mon"

    if run(["iw", "dev", mon_iface, "info"]).returncode != 0:
        raise RuntimeError(
            f"Interface moniteur {mon_iface} introuvable (chipset non supporté ?)"
        )
    return mon_iface


def stop_monitor(mon_iface):
    run(["airmon-ng", "stop", mon_iface])


def set_channel(mon_iface, channel):
    run(["iw", "dev", mon_iface, "set", "channel", str(channel)])
