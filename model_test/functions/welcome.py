@app.route("/welcome")
def welcome():
    guest = request.args.get("guest", "guest").strip()
    with connect() as db:
        offers = db.execute("SELECT title FROM offers WHERE active = 1").fetchall()
    items = "".join(f"<li>{escape(offer['title'])}</li>" for offer in offers)
    return f"<h1>Welcome back, {guest}!</h1><ul>{items}</ul>"
