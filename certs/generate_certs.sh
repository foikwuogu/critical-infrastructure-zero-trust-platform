#!/usr/bin/env bash
# Generates a local CA + certs for mutual TLS between the backend (PEP) and
# the simulated OT/IT services. Run this once before `docker compose up`.
#
# This is a LAB CA for the reference architecture. Do not reuse these keys
# or this CA for anything connected to real infrastructure -- issue certs
# from your organization's actual PKI instead.
set -euo pipefail
cd "$(dirname "$0")"

DAYS=825
SUBJ_BASE="/C=US/ST=TX/O=ZTP-Lab"

echo "Generating CA..."
openssl genrsa -out ca.key 4096
openssl req -x509 -new -nodes -key ca.key -sha256 -days $DAYS \
  -subj "${SUBJ_BASE}/CN=ztp-lab-ca" -out ca.crt

issue_cert () {
  local name="$1"
  local cn="$2"
  echo "Issuing cert for ${name} (CN=${cn})..."
  openssl genrsa -out "${name}.key" 2048
  openssl req -new -key "${name}.key" -subj "${SUBJ_BASE}/CN=${cn}" -out "${name}.csr"
  openssl x509 -req -in "${name}.csr" -CA ca.crt -CAkey ca.key -CAcreateserial \
    -out "${name}.crt" -days $DAYS -sha256
  rm "${name}.csr"
}

# Server cert shared by all simulated OT/IT services (lab-only shortcut --
# in a real deployment each service gets its own identity/cert).
issue_cert "ot-services" "ot-services.ztp.lab"

# Client cert the backend PEP presents when calling OT services.
issue_cert "backend-client" "backend-pep.ztp.lab"

chmod 644 *.crt
chmod 600 *.key
echo "Done. Certs are in $(pwd) -- do not commit *.key files."
