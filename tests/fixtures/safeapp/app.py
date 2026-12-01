# Safe counterpart: nothing here should be reported.
import hashlib
import secrets
import subprocess
import yaml
from flask import Flask, request, render_template

app = Flask(__name__)


@app.route("/user")
def user():
    uid = int(request.args.get("id", "0"))
    cur.execute("SELECT * FROM users WHERE id = %s", (uid,))
    return render_template("user.html", uid=uid)


@app.route("/ping")
def ping():
    subprocess.run(["ping", "-c", "1", "example.org"], check=True)
    return "ok"


def load_config(path):
    with open("config.yml") as f:
        return yaml.safe_load(f)


def new_token():
    return secrets.token_urlsafe(32)


def checksum(data):
    return hashlib.sha256(data).hexdigest()
