import ast
import os
import sqlite3
import subprocess

from flask import Flask, request, render_template_string, send_file
from werkzeug.utils import secure_filename

from utils import build_path, UPLOADS_DIR

app = Flask(__name__)
db = sqlite3.connect("shop.db", check_same_thread=False)


@app.route("/ping")
def ping():
    host = request.args.get("host", "")
    return os.popen("ping -c 1 " + host).read()


@app.route("/ping-checked")
def ping_checked():
    host = request.args.get("host", "")
    if not host.replace(".", "").replace("-", "").isalnum():
        return "bad host", 400
    subprocess.run(["ping", "-c", "1", host], check=True)
    return "ok"


@app.route("/search")
def search():
    name = request.args.get("name", "")
    cur = db.cursor()
    cur.execute(f"SELECT * FROM users WHERE name = '{name}'")
    return {"rows": cur.fetchall()}


@app.route("/search-bound")
def search_bound():
    name = request.args.get("name", "")
    cur = db.cursor()
    cur.execute("SELECT * FROM users WHERE name = ?", (name,))
    return {"rows": cur.fetchall()}


@app.route("/user/<uid>")
def user(uid):
    cur = db.cursor()
    cur.execute("SELECT * FROM users WHERE id = " + uid)
    return {"rows": cur.fetchall()}


@app.route("/hello")
def hello():
    who = request.args.get("who", "world")
    return render_template_string("<h1>Hello " + who + "</h1>")


@app.route("/calc")
def calc():
    expr = request.args.get("e", "1")
    return str(eval(expr))


@app.route("/calc-literal")
def calc_literal():
    expr = request.args.get("e", "1")
    value = ast.literal_eval(expr)
    return str(value)


@app.route("/download")
def download():
    name = request.args.get("file", "")
    return send_file(build_path(name))


@app.route("/download-safe")
def download_safe():
    name = secure_filename(request.args.get("file", ""))
    return send_file(os.path.join(UPLOADS_DIR, name))
