"""État partagé de la session d'audit, protégé par un unique verrou.

Un seul job (scan/capture/crack) tourne à la fois. Toute la synchronisation
est centralisée ici : le reste du code n'a jamais à manipuler de lock.
"""
import threading


class Job:
    """Un traitement en cours et son journal, exposable tel quel en JSON."""

    def __init__(self, kind):
        self.kind = kind          # "scan" | "capture" | "crack"
        self.status = "running"   # "running" | "done" | "error"
        self.log = []
        self.result = None

    def to_dict(self):
        return {
            "type": self.kind,
            "status": self.status,
            "log": list(self.log),
            "result": self.result,
        }


class AuditState:
    """Détenteur thread-safe de l'état d'une session d'audit."""

    def __init__(self):
        self._lock = threading.Lock()
        self._job = None
        self._mon_iface = None
        self._phys_iface = None
        self._confirmed_bssid = None
        self._confirmed_ssid = None

    # --- cycle de vie du job ---------------------------------------------

    def start_job(self, kind):
        """Crée un job, ou renvoie None si un autre tourne déjà (verrou 409)."""
        with self._lock:
            if self._job is not None and self._job.status == "running":
                return None
            self._job = Job(kind)
            return self._job

    def log(self, msg):
        with self._lock:
            if self._job is not None:
                self._job.log.append(msg)

    def finish_job(self, result):
        with self._lock:
            if self._job is not None:
                self._job.status = "done"
                self._job.result = result

    def fail_job(self, error):
        with self._lock:
            if self._job is not None:
                self._job.status = "error"
                self._job.result = {"error": error}

    def job_snapshot(self):
        with self._lock:
            return {"status": "idle"} if self._job is None else self._job.to_dict()

    # --- mode moniteur & cible confirmée ---------------------------------

    def set_monitor(self, mon_iface, phys_iface):
        with self._lock:
            self._mon_iface = mon_iface
            self._phys_iface = phys_iface

    def clear_monitor(self):
        """Oublie l'interface moniteur et renvoie son nom (pour l'arrêter)."""
        with self._lock:
            iface = self._mon_iface
            self._mon_iface = None
            return iface

    def confirm_target(self, bssid, ssid):
        with self._lock:
            self._confirmed_bssid = bssid
            self._confirmed_ssid = ssid

    def target(self):
        """(bssid confirmé, interface moniteur) — l'un ou l'autre peut être None."""
        with self._lock:
            return self._confirmed_bssid, self._mon_iface


def launch(state, kind, work):
    """Démarre `work()` dans un thread sous l'identité d'un job.

    Renvoie False si un job tourne déjà (l'appelant répond alors 409).
    `work` doit renvoyer le dict de résultat, ou lever une exception.
    """
    if state.start_job(kind) is None:
        return False

    def runner():
        try:
            state.finish_job(work())
        except Exception as e:  # noqa: BLE001 - on remonte l'erreur dans le job
            state.fail_job(str(e))

    threading.Thread(target=runner, daemon=True).start()
    return True
