"""Constantes de configuration du backend wifiAUdit.

Tout ce qui est « réglable » (chemins, réseau, durées, outils requis) vit ici,
pour ne pas avoir à fouiller le code métier quand on veut ajuster une valeur.
"""
import os
import tempfile

# wifiaudit/ (le package) puis la racine du projet, qui contient index.html.
PACKAGE_DIR = os.path.dirname(os.path.abspath(__file__))
APP_DIR = os.path.dirname(PACKAGE_DIR)

# Répertoire de travail jetable (captures, hashes, csv de scan).
WORKDIR = tempfile.mkdtemp(prefix="wifiaudit_")

# On n'écoute que sur la boucle locale : jamais d'accès distant.
HOST = "127.0.0.1"
PORT = 5000

# Outils indispensables au fonctionnement (vérifiés par /api/health).
REQUIRED_TOOLS = ["airmon-ng", "airodump-ng", "hcxdumptool", "hcxpcapngtool"]

# Durées des phases passives, en secondes.
SCAN_SECONDS = 15
CAPTURE_SECONDS = 30
