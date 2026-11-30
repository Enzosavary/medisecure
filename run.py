"""Starts MediSecure.
  python run.py           -> http://127.0.0.1:5000
  python run.py --https   -> https://127.0.0.1:5443 (needs certs/, see scripts/gen_cert.sh)"""
import os
import sys

if "--https" in sys.argv:
    os.environ["MEDISECURE_HTTPS"] = "1"

from app import create_app  # noqa: E402

app = create_app()

if __name__ == "__main__":
    if "--https" in sys.argv:
        app.run(host="127.0.0.1", port=5443, debug=False,
                ssl_context=("certs/cert.pem", "certs/key.pem"))
    else:
        app.run(host="127.0.0.1", port=5000, debug=False)   # never debug=True: it exposes a code console
