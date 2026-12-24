import os
import sqlite3

BASE = os.environ.get("SHOP_DATA", "/tmp/shop")
DATABASE = os.path.join(BASE, "shop.db")
FILES = os.path.join(BASE, "files")


def connect():
    db = sqlite3.connect(DATABASE)
    db.row_factory = sqlite3.Row
    return db

def reset():
    os.makedirs(FILES, exist_ok=True)
    if os.path.exists(DATABASE):
        os.remove(DATABASE)
    with connect() as db:
        db.executescript("""
            CREATE TABLE products (id INTEGER PRIMARY KEY, name TEXT, price REAL, stock INTEGER);
            CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT, password TEXT);
            INSERT INTO products VALUES (1, 'Owl mug', 9.5, 12), (2, 'Owl poster', 14.0, 3), (3, 'Owl socks', 7.0, 40);
            INSERT INTO users VALUES (1, 'admin', 'S3cret-Admin-Pass'), (2, 'maya', 'maya-pass');
        """)
    for name, text in (("manual.txt", "How to wash your owl mug."), ("sizes.txt", "Socks: 36 to 45.")):
        with open(os.path.join(FILES, name), "w", encoding="utf-8") as fh:
            fh.write(text)
    with open(os.path.join(BASE, "secret.txt"), "w", encoding="utf-8") as fh:
        fh.write("TOP-SECRET-SUPPLIER-LIST")