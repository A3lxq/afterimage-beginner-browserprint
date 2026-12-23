#!/bin/bash
set -e

: "${CTF_SECRET:?CTF_SECRET must be set}"
export CTF_SECRET

echo "[*] Generating this deployment's browser-profile artifacts (browser_profile.zip)..."
mkdir -p /opt/app/static/artifacts
python3 /opt/app/generate_artifacts.py /opt/app/static/artifacts
chmod -R a+rX /opt/app/static/artifacts

echo "[*] afterimage-beginner-browserprint ready -- serving artifacts on :5000."
exec python3 /opt/app/app.py
