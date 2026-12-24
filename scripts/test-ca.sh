#!/bin/sh
# Make a throwaway CA and a certificate for 127.0.0.1 signed by it, for the TLS trust tests.
# Usage: scripts/test-ca.sh <directory>   (writes ca.pem, ca.key, leaf.pem, leaf.key, expired.pem)
set -eu
export MSYS_NO_PATHCONV=1 # Git Bash on Windows would rewrite "/CN=…" into a path
cd "$1"

cat > ca.cnf <<'CNF'
[req]
distinguished_name = dn
prompt = no
x509_extensions = ext
[dn]
CN = AuthProxy CLI test CA (throwaway)
[ext]
basicConstraints = critical, CA:TRUE
keyUsage = critical, keyCertSign, cRLSign
subjectKeyIdentifier = hash
CNF
cat > leaf.cnf <<'CNF'
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature
extendedKeyUsage = serverAuth
subjectAltName = IP:127.0.0.1
CNF

key() { openssl ecparam -name prime256v1 -genkey -noout | openssl pkcs8 -topk8 -nocrypt -out "$1"; }
key ca.key
key leaf.key
openssl req -x509 -new -config ca.cnf -key ca.key -sha256 -days 2 -out ca.pem
openssl req -new -config ca.cnf -key leaf.key -subj "/CN=127.0.0.1" -out leaf.csr
sign() { openssl x509 -req -in leaf.csr -CA ca.pem -CAkey ca.key -sha256 -extfile leaf.cnf "$@"; }
sign -set_serial 2 -days 2 -out leaf.pem
# Negative days: already expired when made.
sign -set_serial 3 -days -1 -out expired.pem
