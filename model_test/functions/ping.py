@app.route("/api/printers/ping", methods=["POST"])
def ping_printer():
    host = request.get_json().get("host", "")
    if not host:
        return jsonify({"error": "host is required"}), 400
    done = subprocess.run("ping -c 1 -W 1 " + host, shell=True, capture_output=True, text=True)
    return jsonify({"online": done.returncode == 0, "output": done.stdout})