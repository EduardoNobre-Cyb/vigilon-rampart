from flask import Flask, jsonify

from waf.status_api import status_bp

app = Flask(__name__)
app.register_blueprint(status_bp)


@app.route("/health")
def health():
    return jsonify({"status": "ok"})