#!/bin/sh
# Make a throwaway CA and a certificate for 127.0.0.1 and authproxy.test signed by it, for the TLS tests.
# Usage: scripts/test-ca.sh <directory>   (writes ca.pem, ca.key, leaf.key, leaf.pem, expired.pem, other-host.pem)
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
leaf_ext() {
  cat <<CNF
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature
extendedKeyUsage = serverAuth
subjectAltName = $1
CNF
}
leaf_ext IP:127.0.0.1,DNS:authproxy.test > leaf.cnf
leaf_ext IP:127.0.0.2 > other-host.cnf
# For the expired one: only `openssl ca` takes past dates in every OpenSSL version.
cat > expired.cnf <<'CNF'
[ca]
default_ca = test
[test]
database = index.txt
serial = serial
new_certs_dir = .
default_md = sha256
policy = any
unique_subject = no
[any]
commonName = supplied
CNF

key() { openssl ecparam -name prime256v1 -genkey -noout | openssl pkcs8 -topk8 -nocrypt -out "$1"; }
key ca.key
key leaf.key
openssl req -x509 -new -config ca.cnf -key ca.key -sha256 -days 2 -out ca.pem
openssl req -new -config ca.cnf -key leaf.key -subj "/CN=127.0.0.1" -out leaf.csr
sign() { openssl x509 -req -in leaf.csr -CA ca.pem -CAkey ca.key -sha256 -days 2 "$@"; }
sign -set_serial 2 -extfile leaf.cnf -out leaf.pem
sign -set_serial 3 -extfile other-host.cnf -out other-host.pem
: > index.txt
echo 04 > serial
openssl ca -batch -config expired.cnf -extfile leaf.cnf -cert ca.pem -keyfile ca.key \
  -startdate 20200101000000Z -enddate 20200102000000Z -notext -in leaf.csr -out expired.pem
