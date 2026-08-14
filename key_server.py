"""
key_server.py — Serveur de licence minimal a deployer sur Railway.

Role : stocker une paire (cle, sel) par identifiant de script genere, et la
servir uniquement sur demande depuis le script Roblox protege. Rien
d'autre : pas de logique metier, juste un coffre-fort a cles avec
authentification admin pour l'enregistrement/la revocation.

Endpoints :
    POST /register        (auth admin)  -> enregistre {id, key, salt}
    GET  /key/<script_id>               -> renvoie {key, salt}
    POST /revoke/<script_id> (auth admin) -> desactive une licence
    GET  /                              -> healthcheck

Variables d'environnement (a definir dans Railway) :
    ADMIN_SECRET  — secret partage avec codegen.py, obligatoire
    DB_PATH       — chemin du fichier sqlite (optionnel, defaut licenses.db)

ATTENTION disque Railway : le plan gratuit/hobby n'a PAS de disque
persistant garanti entre redeploiements. Pour un usage serieux, remplace
sqlite par une base geree (Railway propose Postgres en un clic) — voir
note en bas de fichier.
"""

import os
import sqlite3
import threading

from flask import Flask, request, jsonify

app = Flask(__name__)

ADMIN_SECRET = os.environ.get("ADMIN_SECRET", "")
DB_PATH = os.environ.get("DB_PATH", "licenses.db")
_lock = threading.Lock()


def _get_conn():
    return sqlite3.connect(DB_PATH)


def _init_db():
    conn = _get_conn()
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS licenses (
            id TEXT PRIMARY KEY,
            key INTEGER NOT NULL,
            salt INTEGER NOT NULL,
            revoked INTEGER NOT NULL DEFAULT 0
        )
        """
    )
    conn.commit()
    conn.close()


_init_db()


def _check_admin():
    return bool(ADMIN_SECRET) and request.headers.get("X-Admin-Secret") == ADMIN_SECRET


@app.route("/")
def index():
    return jsonify({"status": "ok"})


@app.route("/register", methods=["POST"])
def register():
    if not _check_admin():
        return jsonify({"error": "unauthorized"}), 401

    data = request.get_json(force=True, silent=True) or {}
    script_id = data.get("id")
    key = data.get("key")
    salt = data.get("salt")

    if not script_id or key is None or salt is None:
        return jsonify({"error": "champs manquants (id, key, salt)"}), 400

    try:
        key = int(key)
        salt = int(salt)
    except (TypeError, ValueError):
        return jsonify({"error": "key/salt doivent etre des entiers"}), 400

    with _lock:
        conn = _get_conn()
        conn.execute(
            "INSERT OR REPLACE INTO licenses (id, key, salt, revoked) VALUES (?, ?, ?, 0)",
            (script_id, key, salt),
        )
        conn.commit()
        conn.close()

    return jsonify({"ok": True, "id": script_id})


@app.route("/key/<script_id>", methods=["GET"])
def get_key(script_id):
    conn = _get_conn()
    row = conn.execute(
        "SELECT key, salt, revoked FROM licenses WHERE id = ?", (script_id,)
    ).fetchone()
    conn.close()

    if not row:
        return jsonify({"error": "licence introuvable"}), 404

    key, salt, revoked = row
    if revoked:
        return jsonify({"error": "licence revoquee"}), 403

    return jsonify({"key": key, "salt": salt})


@app.route("/revoke/<script_id>", methods=["POST"])
def revoke(script_id):
    if not _check_admin():
        return jsonify({"error": "unauthorized"}), 401

    with _lock:
        conn = _get_conn()
        conn.execute("UPDATE licenses SET revoked = 1 WHERE id = ?", (script_id,))
        conn.commit()
        conn.close()

    return jsonify({"ok": True})


if __name__ == "__main__":
    port = int(os.environ.get("PORT", 8080))
    app.run(host="0.0.0.0", port=port)

# ---------------------------------------------------------------------------
# Note migration Postgres (recommande pour production) :
#   1. Sur Railway, ajoute un plugin "PostgreSQL" a ton projet.
#   2. Railway fournit une variable DATABASE_URL automatiquement.
#   3. Remplace les appels sqlite3 ci-dessus par psycopg2 (pip install
#      psycopg2-binary) en te connectant avec DATABASE_URL.
# Tant que tu es en phase de test, sqlite suffit largement.
# ---------------------------------------------------------------------------
