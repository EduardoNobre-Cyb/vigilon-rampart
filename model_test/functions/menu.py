@app.route("/menu")
def menu():
    name = request.args.get("name", "dinner.txt")
    path = os.path.realpath(os.path.join(MENUS, name))
    if not path.startswith(MENUS + os.sep) or not os.path.isfile(path):
        abort(404)
    with open(path, encoding="utf-8") as fh:
        return Response(fh.read(), mimetype="text/plain")