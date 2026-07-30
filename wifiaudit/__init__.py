"""wifiAUdit — backend local pour auditer TA PROPRE box WiFi.

Fabrique l'application Flask, câble l'état de session et les routes, et
force l'en-tête CORS sur la seule origine locale autorisée.
"""
from flask import Flask

from . import config
from .routes import create_blueprint
from .state import AuditState

__all__ = ["create_app"]


def create_app():
    app = Flask(__name__, static_folder=None)

    state = AuditState()
    app.register_blueprint(create_blueprint(state))

    @app.after_request
    def only_localhost(resp):
        resp.headers["Access-Control-Allow-Origin"] = f"http://{config.HOST}:{config.PORT}"
        return resp

    return app
