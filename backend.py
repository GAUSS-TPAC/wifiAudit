#!/usr/bin/env python3
"""
wifiAUdit — backend local pour auditer TA PROPRE box WiFi.

Ne cible jamais un réseau tant que l'utilisateur n'a pas tapé deux fois,
dans l'interface, le SSID exact de la cible pour confirmer qu'il lui
appartient. N'écoute que sur 127.0.0.1 : pas d'accès distant.

Lancement : sudo python3 backend.py
"""
import csv
import glob
import os
import re
import shutil
import subprocess
import tempfile
import threading
import time
import uuid

from flask import Flask, jsonify, request, send_from_directory

APP_DIR = os.path.dirname(os.path.abspath(__file__))
WORKDIR = tempfile.mkdtemp(prefix="wifiaudit_")

app = Flask(__name__, static_folder=None)

STATE = {
    "mon_iface": None,
    "phys_iface": None,
    "confirmed_bssid": None,
    "confirmed_ssid": None,
    "job": None,  # {"type": "scan"|"capture"|"crack", "status": "running"|"done"|"error", "log": [...], "result": ...}
}
LOCK = threading.Lock()

REQUIRED_TOOLS = ["airmon-ng", "airodump-ng", "hcxdumptool", "hcxpcapngtool"]


def run(cmd, timeout=None, check=False):
    return subprocess.run(
        cmd, capture_output=True, text=True, timeout=timeout, check=check
    )


def log_job(msg):
    with LOCK:
        if STATE["job"] is not None:
            STATE["job"]["log"].append(msg)


def require_root():
    if os.geteuid() != 0:
        raise RuntimeError("Ce backend doit tourner en root : sudo python3 backend.py")


@app.after_request
def only_localhost(resp):
    resp.headers["Access-Control-Allow-Origin"] = "http://127.0.0.1:5000"
    return resp


@app.route("/")
def index():
    return send_from_directory(APP_DIR, "index.html")


@app.route("/api/health")
def health():
    missing = [t for t in REQUIRED_TOOLS if shutil.which(t) is None]
    has_cracker = shutil.which("hashcat") or shutil.which("aircrack-ng")
    return jsonify({
        "root": os.geteuid() == 0,
        "missing_tools": missing,
        "has_cracker": bool(has_cracker),
    })


@app.route("/api/interfaces")
def interfaces():
    out = run(["iw", "dev"]).stdout
    ifaces = re.findall(r"Interface\s+(\S+)", out)
    return jsonify({"interfaces": ifaces})


@app.route("/api/scan/start", methods=["POST"])
def scan_start():
    try:
        require_root()
    except RuntimeError as e:
        return jsonify({"error": str(e)}), 400

    data = request.get_json(force=True)
    phys_iface = data.get("interface")
    if not phys_iface:
        return jsonify({"error": "interface manquante"}), 400

    with LOCK:
        if STATE["job"] and STATE["job"]["status"] == "running":
            return jsonify({"error": "un job tourne déjà"}), 409
        STATE["job"] = {"type": "scan", "status": "running", "log": [], "result": None}

    def worker():
        try:
            log_job(f"Arrêt des process concurrents sur {phys_iface}...")
            run(["airmon-ng", "check", "kill"])

            log_job(f"Passage de {phys_iface} en mode moniteur...")
            run(["airmon-ng", "start", phys_iface])

            out = run(["iw", "dev"]).stdout
            mons = re.findall(r"Interface\s+(\S*mon\S*)", out)
            mon_iface = mons[0] if mons else phys_iface + "mon"
            check = run(["iw", "dev", mon_iface, "info"])
            if check.returncode != 0:
                raise RuntimeError(f"Interface moniteur {mon_iface} introuvable (chipset non supporté ?)")

            with LOCK:
                STATE["mon_iface"] = mon_iface
                STATE["phys_iface"] = phys_iface

            log_job(f"Mode moniteur actif : {mon_iface}. Scan 15s...")
            prefix = os.path.join(WORKDIR, "scan")
            for f in glob.glob(prefix + "-*"):
                os.remove(f)
            proc = subprocess.Popen(
                ["airodump-ng", mon_iface, "--write", prefix, "--output-format", "csv"],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            )
            time.sleep(15)
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()

            csv_files = sorted(glob.glob(prefix + "-*.csv"))
            if not csv_files:
                raise RuntimeError("Aucun résultat de scan (réessaie).")

            networks = []
            with open(csv_files[0], newline="", encoding="utf-8", errors="ignore") as f:
                reader = csv.reader(f)
                rows = list(reader)
            for row in rows:
                if len(row) < 14:
                    continue
                bssid = row[0].strip()
                if not re.match(r"^[0-9A-Fa-f]{2}(:[0-9A-Fa-f]{2}){5}$", bssid):
                    continue
                channel = row[3].strip()
                ssid = row[13].strip()
                if ssid:
                    networks.append({"bssid": bssid, "channel": channel, "ssid": ssid})

            with LOCK:
                STATE["job"]["status"] = "done"
                STATE["job"]["result"] = {"networks": networks}
            log_job(f"Scan terminé : {len(networks)} réseau(x) trouvé(s).")
        except Exception as e:
            with LOCK:
                STATE["job"]["status"] = "error"
                STATE["job"]["result"] = {"error": str(e)}
            log_job(f"Erreur : {e}")

    threading.Thread(target=worker, daemon=True).start()
    return jsonify({"started": True})


@app.route("/api/confirm", methods=["POST"])
def confirm():
    """Verrou de sécurité : il faut fournir deux fois le même SSID tapé par l'utilisateur."""
    data = request.get_json(force=True)
    bssid = (data.get("bssid") or "").strip()
    ssid1 = (data.get("ssid") or "").strip()
    ssid2 = (data.get("ssid_confirm") or "").strip()
    owner_ack = data.get("owner_ack") is True

    if not owner_ack:
        return jsonify({"error": "Tu dois cocher la confirmation de propriété du réseau."}), 400
    if not bssid or not ssid1:
        return jsonify({"error": "BSSID et SSID requis."}), 400
    if ssid1 != ssid2:
        return jsonify({"error": "Les deux saisies du SSID ne correspondent pas."}), 400

    with LOCK:
        STATE["confirmed_bssid"] = bssid
        STATE["confirmed_ssid"] = ssid1

    return jsonify({"confirmed": True, "bssid": bssid, "ssid": ssid1})


@app.route("/api/capture/start", methods=["POST"])
def capture_start():
    with LOCK:
        if not STATE["confirmed_bssid"] or not STATE["mon_iface"]:
            return jsonify({"error": "Cible non confirmée ou mode moniteur non actif. Fais /api/confirm et /api/scan/start d'abord."}), 400
        if STATE["job"] and STATE["job"]["status"] == "running":
            return jsonify({"error": "un job tourne déjà"}), 409
        STATE["job"] = {"type": "capture", "status": "running", "log": [], "result": None}
        mon_iface = STATE["mon_iface"]
        bssid = STATE["confirmed_bssid"]

    data = request.get_json(force=True) or {}
    channel = data.get("channel")

    def worker():
        try:
            if channel:
                log_job(f"Réglage du canal {channel}...")
                run(["iw", "dev", mon_iface, "set", "channel", str(channel)])

            cap_file = os.path.join(WORKDIR, "capture.pcapng")
            if os.path.exists(cap_file):
                os.remove(cap_file)

            log_job("Capture PMKID/handshake en cours (30s, passif — pas de désauth)...")
            proc = subprocess.Popen(
                ["hcxdumptool", "-i", mon_iface, "-o", cap_file,
                 f"--filterlist_ap={bssid}", "--filtermode=2", "--enable_status=1"],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            )
            time.sleep(30)
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()

            if not os.path.exists(cap_file) or os.path.getsize(cap_file) == 0:
                raise RuntimeError("Aucune capture obtenue. Rapproche-toi de la box et réessaie.")

            hash_file = os.path.join(WORKDIR, "hash.22000")
            if os.path.exists(hash_file):
                os.remove(hash_file)
            run(["hcxpcapngtool", "-o", hash_file, cap_file])

            if not os.path.exists(hash_file) or os.path.getsize(hash_file) == 0:
                raise RuntimeError("Pas de handshake/PMKID exploitable. Réessaie, ou attends qu'un appareil se (re)connecte.")

            with LOCK:
                STATE["job"]["status"] = "done"
                STATE["job"]["result"] = {"hash_file": hash_file, "cap_file": cap_file}
            log_job("Capture convertie au format hashcat avec succès.")
        except Exception as e:
            with LOCK:
                STATE["job"]["status"] = "error"
                STATE["job"]["result"] = {"error": str(e)}
            log_job(f"Erreur : {e}")

    threading.Thread(target=worker, daemon=True).start()
    return jsonify({"started": True})


@app.route("/api/crack/start", methods=["POST"])
def crack_start():
    data = request.get_json(force=True)
    wordlist = data.get("wordlist")
    if not wordlist or not os.path.isfile(wordlist):
        return jsonify({"error": f"Wordlist introuvable : {wordlist}"}), 400

    hash_file = os.path.join(WORKDIR, "hash.22000")
    if not os.path.isfile(hash_file):
        return jsonify({"error": "Pas de capture convertie. Lance d'abord /api/capture/start."}), 400

    with LOCK:
        if STATE["job"] and STATE["job"]["status"] == "running":
            return jsonify({"error": "un job tourne déjà"}), 409
        STATE["job"] = {"type": "crack", "status": "running", "log": [], "result": None}

    def worker():
        try:
            if shutil.which("hashcat"):
                log_job("Lancement de hashcat...")
                run(["hashcat", "-m", "22000", hash_file, wordlist, "--quiet"], timeout=None)
                shown = run(["hashcat", "-m", "22000", hash_file, "--show"]).stdout.strip()
                found = shown if shown else None
            else:
                log_job("hashcat absent, fallback aircrack-ng...")
                cap_file = os.path.join(WORKDIR, "capture.pcapng")
                with LOCK:
                    bssid = STATE["confirmed_bssid"]
                res = run(["aircrack-ng", "-w", wordlist, "-b", bssid, cap_file])
                found = res.stdout

            with LOCK:
                STATE["job"]["status"] = "done"
                STATE["job"]["result"] = {"found": found}
            log_job("Cassage terminé.")
        except Exception as e:
            with LOCK:
                STATE["job"]["status"] = "error"
                STATE["job"]["result"] = {"error": str(e)}
            log_job(f"Erreur : {e}")

    threading.Thread(target=worker, daemon=True).start()
    return jsonify({"started": True})


@app.route("/api/job/status")
def job_status():
    with LOCK:
        if STATE["job"] is None:
            return jsonify({"status": "idle"})
        return jsonify(STATE["job"])


@app.route("/api/cleanup", methods=["POST"])
def cleanup():
    with LOCK:
        mon_iface = STATE["mon_iface"]
    if mon_iface:
        run(["airmon-ng", "stop", mon_iface])
        with LOCK:
            STATE["mon_iface"] = None
    return jsonify({"cleaned": True})


if __name__ == "__main__":
    print(f"[wifiAUdit] Répertoire de travail : {WORKDIR}")
    if os.geteuid() != 0:
        print("ATTENTION : lance ce backend avec sudo pour le mode moniteur/capture (sudo python3 backend.py)")
    app.run(host="127.0.0.1", port=5000, debug=False)
