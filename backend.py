#!/usr/bin/env python3
"""Point d'entrée du backend wifiAUdit.

Audite TA PROPRE box WiFi. N'écoute que sur 127.0.0.1 (aucun accès distant) et
n'agit sur une cible qu'après confirmation explicite de propriété dans l'UI.

Lancement : sudo python3 backend.py

Le code est organisé dans le package `wifiaudit/` :
  config.py      constantes          state.py       état/jobs thread-safe
  system.py      appels système      operations.py  scan/capture/crack
  routes.py      endpoints HTTP      __init__.py    create_app()
"""
import os

from wifiaudit import config, create_app

app = create_app()

if __name__ == "__main__":
    print(f"[wifiAUdit] Répertoire de travail : {config.WORKDIR}")
    if not os.geteuid() == 0:
        print("ATTENTION : lance ce backend avec sudo pour le mode moniteur/capture "
              "(sudo python3 backend.py)")
    app.run(host=config.HOST, port=config.PORT, debug=False)
