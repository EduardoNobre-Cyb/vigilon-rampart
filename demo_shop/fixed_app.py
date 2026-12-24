from flask import Flask, jsonify, request, send_from_directory
from markupsafe import escape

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
        rows = db.execute("SELECT name, price FROM products WHERE id = ?", (product_id,)).fetchall()
    return jsonify([dict(row) for row in rows])

@app.route("/products")
def products():
    sort = {"name": "name", "price": "price"}.get(request.args.get("sort"), "name")
    with connect() as db:
        rows = db.execute(f"SELECT name, price FROM products ORDER BY {sort}").fetchall()
    return jsonify([dict(row) for row in rows])

@app.route("/login", methods=["POST"])
def login():
    username = request.form.get("username", "")
    password = request.form.get("password", "")
    query = "SELECT username FROM users WHERE username = ? AND password = ?"
    with connect() as db:
        user = db.execute(query, (username, password)).fetchone()
    if user is None:
        return jsonify({"error": "Wrong username or password"}), 401
    return jsonify({"welcome": user["username"]})

@app.route("/api/stock", methods=["POST"])
def stock():
    data = request.get_json()
    with connect() as db:
        rows = db.execute("SELECT name, stock FROM products WHERE id = ?", (str(data["id"]),)).fetchall()
    return jsonify([dict(row) for row in rows])

@app.route("/download")
def download():
    name = request.args.get("file", "manual.txt")
    return send_from_directory(FILES, name)

@app.route("/manual/<path:name>")
def manual(name):
    return send_from_directory(FILES, name)

@app.route("/search")
def search():
    words = request.args.get("q", "")
    with connect() as db:
        rows = db.execute("SELECT name FROM products WHERE name LIKE ?", (f"%{words}%",)).fetchall()
    items = "".join(f"<li>{row['name']}</li>" for row in rows)
    return f"<h1>Results for {escape(words)}</h1><ul>{items}</ul>"

@app.route("/contact", methods=["POST"])
def contact():
    message = request.form.get("message", "")
    return jsonify({"received": len(message)})