import os

from flask import Flask, redirect, render_template, url_for


app = Flask(__name__, template_folder="templates", static_folder="static")


@app.get("/")
def index():
    api_base = os.environ.get("VEHICLECHAIN_API_URL", "http://127.0.0.1:5001")
    return render_template("index.html", api_base=api_base.rstrip("/"))


@app.get("/make/transaction")
def make_transaction():
    return redirect(url_for("index") + "#service")


@app.get("/view/transactions")
def view_transactions():
    return redirect(url_for("index") + "#history")


if __name__ == "__main__":
    app.run(
        host="127.0.0.1",
        port=int(os.environ.get("VEHICLECHAIN_CLIENT_PORT", "8000")),
        debug=False,
        use_reloader=False,
    )

