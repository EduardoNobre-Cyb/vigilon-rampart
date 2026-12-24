@app.route("/review", methods=["POST"])
def review():
    author = escape(request.form.get("author", ""))
    text = escape(request.form.get("text", ""))
    return f"<h1>Thank you, {author}!</h1><blockquote>{text}</blockquote>"