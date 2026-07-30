"""Endpoints HTTP. Volontairement fins : ils valident l'entrée, délèguent à
`operations` via `launch`, et formatent la réponse. Aucune logique métier ici.
"""
import os

from flask import Blueprint, jsonify, request, send_from_directory

from . import config, operations, system
from .state import launch

_NOT_ROOT_MSG = "Ce backend doit tourner en root : sudo python3 backend.py"


def create_blueprint(state):
    bp = Blueprint("wifiaudit", __name__)

    @bp.route("/")
    def index():
        return send_from_directory(config.APP_DIR, "index.html")

    @bp.route("/api/health")
    def health():
        return jsonify({
            "root": system.is_root(),
            "missing_tools": system.missing_tools(),
            "has_cracker": system.has_cracker(),
        })

    @bp.route("/api/interfaces")
    def interfaces():
        return jsonify({"interfaces": system.list_interfaces()})

    @bp.route("/api/scan/start", methods=["POST"])
    def scan_start():
        if not system.is_root():
            return jsonify({"error": _NOT_ROOT_MSG}), 400

        phys_iface = (request.get_json(force=True) or {}).get("interface")
        if not phys_iface:
            return jsonify({"error": "interface manquante"}), 400

        if not launch(state, "scan", lambda: operations.scan(state, phys_iface)):
            return jsonify({"error": "un job tourne déjà"}), 409
        return jsonify({"started": True})

    @bp.route("/api/confirm", methods=["POST"])
    def confirm():
        # Verrou de sécurité : le SSID doit être saisi deux fois à l'identique
        # et la propriété du réseau explicitement cochée.
        data = request.get_json(force=True) or {}
        bssid = (data.get("bssid") or "").strip()
        ssid1 = (data.get("ssid") or "").strip()
        ssid2 = (data.get("ssid_confirm") or "").strip()

        if data.get("owner_ack") is not True:
            return jsonify({"error": "Tu dois cocher la confirmation de propriété du réseau."}), 400
        if not bssid or not ssid1:
            return jsonify({"error": "BSSID et SSID requis."}), 400
        if ssid1 != ssid2:
            return jsonify({"error": "Les deux saisies du SSID ne correspondent pas."}), 400

        state.confirm_target(bssid, ssid1)
        return jsonify({"confirmed": True, "bssid": bssid, "ssid": ssid1})

    @bp.route("/api/capture/start", methods=["POST"])
    def capture_start():
        bssid, mon_iface = state.target()
        if not bssid or not mon_iface:
            return jsonify({
                "error": "Cible non confirmée ou mode moniteur non actif. "
                         "Fais /api/confirm et /api/scan/start d'abord."
            }), 400

        channel = (request.get_json(force=True) or {}).get("channel")
        if not launch(state, "capture", lambda: operations.capture(state, channel)):
            return jsonify({"error": "un job tourne déjà"}), 409
        return jsonify({"started": True})

    @bp.route("/api/crack/start", methods=["POST"])
    def crack_start():
        wordlist = (request.get_json(force=True) or {}).get("wordlist")
        if not wordlist or not os.path.isfile(wordlist):
            return jsonify({"error": f"Wordlist introuvable : {wordlist}"}), 400

        hash_file = os.path.join(config.WORKDIR, "hash.22000")
        if not os.path.isfile(hash_file):
            return jsonify({"error": "Pas de capture convertie. Lance d'abord /api/capture/start."}), 400

        if not launch(state, "crack", lambda: operations.crack(state, wordlist)):
            return jsonify({"error": "un job tourne déjà"}), 409
        return jsonify({"started": True})

    @bp.route("/api/job/status")
    def job_status():
        return jsonify(state.job_snapshot())

    @bp.route("/api/cleanup", methods=["POST"])
    def cleanup():
        mon_iface = state.clear_monitor()
        if mon_iface:
            system.stop_monitor(mon_iface)
        return jsonify({"cleaned": True})

    return bp
