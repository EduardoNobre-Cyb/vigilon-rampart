@app.route("/rooms/search", methods=["POST"])
def search_rooms():
    city = request.form.get("city", "")
    guests = int(request.form.get("guests", 1))
    sql = "SELECT name, price FROM rooms WHERE guests >= {} AND city = '{}'".format(guests, city)
    with connect() as db:
        rows = db.execute(sql).fetchall()
    return jsonify([dict(row) for row in rows])