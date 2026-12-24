import os

from flask import Flask, abort, jsonify, request

from data import FILES, connect, reset

app = Flask(__name__)
reset()


@app.route("/")
def home():
    return "<h1>Owl Shop</h1><p><a href='/products'>Products</a></p>"

@app.route("/product")
def product():
    product_id = request.args.get("id", "1")
    with connect() as db:
        rows = db.execute("SELECT name, price FROM products WHERE id = " + product_id).fetchall()
        return jsonify([dict(row) for row in rows])

@app.route("/products")
def products():
    sort = request.args.get("sort", "name")
    with connect() as db:
        rows = db.execute(f"SELECT name, price FROM products ORDER BY {sort}").fetchall()
    return jsonify([dict(row) for row in rows])

@app.route("/login", methods=["POST"])
def login():
    username = request.form.get("username", "")
    password = request.form.get("password", "")
    query = "SELECT username FROM users WHERE username = '%s' AND password = '%s'" % (username, password)
    with connect() as db:
        user = db.execute(query).fetchone()
    if user is None:
        return jsonify({"error": "Wrong username or password"}), 401
    return jsonify({"welcome": user["username"]})

@app.route("/api/stock", methods=["POST"])
def stock():
    data = request.get_json()
    with connect() as db:
        rows = db.execute(f"SELECT name, stock FROM products WHERE id = {data['id']}").fetchall()
    return jsonify([dict(row) for row in rows])

@app.route("/download")
def download():
    name = request.args.get("file", "manual.txt")
    path = os.path.join(FILES, name)
    if not os.path.isfile(path):
        abort(404)
    with open(path, encoding="utf-8") as fh:
        return fh.read(), 200, {"Content-Type": "text/plain"}

@app.route("/manual/<path:name>")
def manual(name):
    path = FILES + "/" + name
    if not os.path.isfile(path):
        abort(404)
    with open(path, encoding="utf-8") as fh:
        return fh.read(), 200, {"Content-Type": "text/plain"}

@app.route("/search")
def search():
    words = request.args.get("q", "")
    with connect() as db:
        rows = db.execute("SELECT name FROM products WHERE name LIKE ?", (f"%{words}%",)).fetchall()
    items = "".join(f"<li>{row['name']}</li>" for row in rows)
    return f"<h1>Results for {words}</h1><ul>{items}</ul>"

@app.route("/contact", methods=["POST"])
def contact():
    message = request.form.get("message", "")
    return jsonify({"received": len(message)})