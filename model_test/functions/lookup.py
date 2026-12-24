@app.route("/api/printers/lookup", methods=["POST"])
def lookup_printer():
    host = str(request.get_json().get("host", ""))
    done = subprocess.run(["getent", "hosts", "--", host], capture_output=True, text=True)
    return jsonify({"found": done.returncode == 0, "output": done.stdout})