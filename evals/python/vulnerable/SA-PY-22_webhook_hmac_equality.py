import hashlib
import hmac
import os

from flask import Flask, abort, request

app = Flask(__name__)
SECRET = os.environ["WEBHOOK_SECRET"].encode()


@app.post("/webhooks/payments")
def payments():
    sig = request.headers.get("X-Signature", "")
    if hmac.new(SECRET, request.get_data(), hashlib.sha256).hexdigest() != sig:
        abort(401)
    return "", 204
