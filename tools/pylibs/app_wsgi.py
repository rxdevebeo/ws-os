# WSGI-приложение Flask для gunicorn.
from flask import Flask, jsonify
app = Flask(__name__)
@app.get("/healthz")
def healthz():
    return jsonify(ok=True)
