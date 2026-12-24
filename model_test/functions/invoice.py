@app.route("/invoice")
def invoice():
    year = int(request.args.get("year", 2026))
    name = request.args.get("name", "")
    path = f"{INVOICES}/{year}/{name}"
    try:
        with open(path, encoding="utf-8") as fh:
            return Response(fh.read(), mimetype="text/plain")
    except OSError:
        return "No such invoice", 404
