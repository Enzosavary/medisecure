#!/usr/bin/env bash
# Generates a self-signed TLS certificate for local HTTPS (Lecture 5: certificates / PKI).
# In production the certificate would be signed by a trusted CA (e.g. Let's Encrypt).
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p certs
openssl req -x509 -newkey rsa:3072 -sha256 -days 365 -nodes \
  -keyout certs/key.pem -out certs/cert.pem \
  -subj "/CN=localhost/O=MediSecure demo" \
  -addext "subjectAltName=DNS:localhost,IP:127.0.0.1"
chmod 600 certs/key.pem
echo "Certificate created in certs/. Start with: python run.py --https"
openssl x509 -in certs/cert.pem -noout -subject -dates -fingerprint -sha256
