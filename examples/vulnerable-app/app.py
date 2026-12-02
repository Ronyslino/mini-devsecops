# Deliberately insecure sample used to demonstrate the pipeline. Do not deploy.
import hashlib
import pickle
import sqlite3
import subprocess
import requests
import yaml
from flask import Flask, request

app = Flask(__name__)
AWS_ACCESS_KEY_ID = "AKIAIOSFODNN7EXAMPLE"  # AWS documentation example key, not a real credential
db_password = "Pr0d-Db!2026#secret"


@app.route("/user")
def user():
    con = sqlite3.connect("app.db")
    return str(con.execute(f"SELECT * FROM users WHERE name = '{request.args['name']}'").fetchall())


@app.route("/ping")
def ping():
    return subprocess.check_output("ping -c 1 " + request.args["host"], shell=True)


@app.route("/load", methods=["POST"])
def load():
    cfg = yaml.load(request.data)
    obj = pickle.loads(request.files["f"].read())
    return str(cfg) + str(obj)


def fingerprint(data):
    return hashlib.md5(data).hexdigest()


def fetch(url):
    return requests.get(url, verify=False).text


if __name__ == "__main__":
    app.run(debug=True)
