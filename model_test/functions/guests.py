@app.route("/guests")
def guests():
    column = request.args.get("sort", "name")
    if column not in ("name", "arrival"):
        column = "name"
    with connect() as db:
        rows = db.execute(f"SELECT name, arrival FROM guests ORDER BY {column}").fetchall()
    return jsonify([dict(row) for row in rows])

