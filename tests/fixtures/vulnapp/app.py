# Intentionally vulnerable sample for taintwise tests. Do not deploy.
import os
import pickle
import subprocess
import hashlib
import requests
import yaml
from flask import Flask, request, render_template_string, redirect

app = Flask(__name__)


@app.route("/user")
def user():
    uid = request.args.get("id")
    cur.execute(f"SELECT * FROM users WHERE id = {uid}")
    return "ok"


@app.route("/ping")
def ping():
    host = request.args.get("host")
    subprocess.run("ping -c 1 " + host, shell=True)
    os.system("nslookup " + host)
    return "ok"


@app.route("/calc")
def calc():
    return str(eval(request.args.get("expr")))


@app.route("/hello")
def hello():
    return render_template_string("Hello " + request.args.get("name"))


@app.route("/load", methods=["POST"])
def load():
    obj = pickle.loads(request.data)
    cfg = yaml.load(request.data)
    return str(obj) + str(cfg)


@app.route("/fetch")
def fetch():
    return requests.get(request.args["url"]).text


@app.route("/go")
def go():
    return redirect(request.args.get("next"))


@app.route("/file")
def read_file():
    return open(os.path.join("/srv/files", request.args["name"])).read()


def store_password(pw):
    return hashlib.md5(pw.encode()).hexdigest()


def call_partner():
    return requests.get("https://partner.internal/api", verify=False)


if __name__ == "__main__":
    app.run(debug=True)
