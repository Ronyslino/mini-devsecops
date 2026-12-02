# The same features as vulnerable-app, written safely.
import hashlib
import os
import sqlite3
import subprocess
import requests
import yaml
from flask import Flask, request, abort

app = Flask(__name__)
API_KEY = os.environ.get("API_KEY", "")


@app.route("/user")
def user():
    con = sqlite3.connect("app.db")
    return str(con.execute("SELECT * FROM users WHERE name = ?", (request.args["name"],)).fetchall())


@app.route("/ping")
def ping():
    host = request.args["host"]
    if not host.replace(".", "").replace("-", "").isalnum():
        abort(400)
    return subprocess.check_output(["ping", "-c", "1", host])


@app.route("/load", methods=["POST"])
def load():
    return str(yaml.safe_load(request.data))


def fingerprint(data):
    return hashlib.sha256(data).hexdigest()


def fetch(url):
    return requests.get(url, timeout=5).text


if __name__ == "__main__":
    app.run()
