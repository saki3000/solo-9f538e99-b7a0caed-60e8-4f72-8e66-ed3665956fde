#!/usr/bin/env bash
#
# Generate a small offline PKI for the edge-chain-planner self-tests using the
# system OpenSSL CLI.  Everything is written into the output directory; no
# network access is used.
#
# Topology (all names/keys are intentionally distinct where the scenario needs
# it; A and B below are the "same subject + same public key, different issuer"
# cross-signed pair):
#
#   ROOT_OLD (KO)                     ROOT_NEW (KN)
#        ^  signed by KO                    ^  signed by KN
#        |                                |
#   A = i_old.pem                 B = i_newcross.pem
#   subject=Edge Intermediate,   subject=Edge Intermediate,
#   key=KI (same key as A)         key=KI (same key as A)
#
#   C = x_oldroot_by_new.pem: subject=ROOT_OLD name, key=KO, signed by KN
#   D = x_newroot_by_old.pem: subject=ROOT_NEW name, key=KN, signed by KO
#
#   Leaf L (DNS:$DOMAIN, EKU serverAuth) is signed by KI, i.e. its issuer is
#   "GSB Edge Intermediate".
#
# Scenario "cross" candidates = [A, B, C, D]:
#   common chain L,A,C  -> OLD group verifies via trusted ROOT_OLD at prefix A;
#                          NEW group verifies L-A-C -> C signed by KN = ROOT_NEW.
#   common chain L,B,D  -> NEW group verifies at prefix B;
#                          OLD group verifies L-B-D -> D signed by KO = ROOT_OLD.
# Scenario "nocommon" candidates = [A, B] only:
#   OLD group alone -> L,A ; NEW group alone -> L,B ; no single linked chain
#   can serve both because no bridge cert connects the two branches.
#
# Usage: scripts/make_fixtures.sh [OUTPUT_DIR] [DOMAIN]
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
OUT="${1:-${REPO_ROOT}/test-work/fixtures}"
DOMAIN="${2:-gsb-example.test}"
OPENSSL_BIN="${OPENSSL_BIN:-openssl}"

mkdir -p "${OUT}"
cd "${OUT}"

log() { printf '\n== %s ==\n' "$*"; }

# ---------------------------------------------------------------- extensions
cat > root.ext <<'EOF'
basicConstraints = critical,CA:TRUE
keyUsage = critical,keyCertSign,cRLSign
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always
EOF

cat > inter.ext <<'EOF'
basicConstraints = critical,CA:TRUE
keyUsage = critical,keyCertSign,cRLSign
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid
EOF

cat > cross.ext <<'EOF'
basicConstraints = critical,CA:TRUE
keyUsage = critical,keyCertSign,cRLSign
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid
EOF

cat > leaf.ext <<EOF
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature
extendedKeyUsage = serverAuth
subjectAltName = DNS:${DOMAIN}
authorityKeyIdentifier = keyid
EOF

# ---------------------------------------------------------------- roots
# NOTE: `openssl req -x509` takes extensions via repeated -addext (the
# -extfile option belongs to `openssl x509 -req`).
ROOT_ADD_EXTS=(
  -addext "basicConstraints=critical,CA:TRUE"
  -addext "keyUsage=critical,keyCertSign,cRLSign"
  -addext "subjectKeyIdentifier=hash"
  -addext "authorityKeyIdentifier=keyid:always"
)

log "root OLD (CN=GSB Test Root Old)"
"${OPENSSL_BIN}" req -x509 -newkey rsa:2048 -nodes \
  -keyout root_old.key -out root_old.pem -days 3650 \
  -subj "/CN=GSB Test Root Old/O=GSB SelfTest" \
  "${ROOT_ADD_EXTS[@]}"

log "root NEW (CN=GSB Test Root New)"
"${OPENSSL_BIN}" req -x509 -newkey rsa:2048 -nodes \
  -keyout root_new.key -out root_new.pem -days 3650 \
  -subj "/CN=GSB Test Root New/O=GSB SelfTest" \
  "${ROOT_ADD_EXTS[@]}"

# ---------------------------------------------------------------- intermediate key + CSR
log "intermediate key KI + CSR (CN=GSB Edge Intermediate)"
"${OPENSSL_BIN}" genrsa -out inter.key 2048 2>/dev/null
"${OPENSSL_BIN}" req -new -key inter.key -out inter.csr \
  -subj "/CN=GSB Edge Intermediate/O=GSB SelfTest"

log "A: intermediate cert signed by ROOT_OLD (i_old.pem)"
"${OPENSSL_BIN}" x509 -req -in inter.csr \
  -CA root_old.pem -CAkey root_old.key -CAcreateserial \
  -out i_old.pem -days 1095 -extfile inter.ext

log "B: same subject+key cross-signed by ROOT_NEW (i_newcross.pem)"
"${OPENSSL_BIN}" x509 -req -in inter.csr \
  -CA root_new.pem -CAkey root_new.key -CAcreateserial \
  -out i_newcross.pem -days 1095 -extfile inter.ext

# ---------------------------------------------------------------- root-name cross bridges
log "C: ROOT_OLD name/key cross-cert signed by ROOT_NEW (x_oldroot_by_new.pem)"
"${OPENSSL_BIN}" req -new -key root_old.key -out oldroot_cross.csr \
  -subj "/CN=GSB Test Root Old/O=GSB SelfTest"
"${OPENSSL_BIN}" x509 -req -in oldroot_cross.csr \
  -CA root_new.pem -CAkey root_new.key -CAcreateserial \
  -out x_oldroot_by_new.pem -days 1095 -extfile cross.ext

log "D: ROOT_NEW name/key cross-cert signed by ROOT_OLD (x_newroot_by_old.pem)"
"${OPENSSL_BIN}" req -new -key root_new.key -out newroot_cross.csr \
  -subj "/CN=GSB Test Root New/O=GSB SelfTest"
"${OPENSSL_BIN}" x509 -req -in newroot_cross.csr \
  -CA root_old.pem -CAkey root_old.key -CAcreateserial \
  -out x_newroot_by_old.pem -days 1095 -extfile cross.ext

# ---------------------------------------------------------------- leaf
log "leaf L (CN/SAN=${DOMAIN}, EKU serverAuth), signed by KI via A"
"${OPENSSL_BIN}" genrsa -out leaf.key 2048 2>/dev/null
"${OPENSSL_BIN}" req -new -key leaf.key -out leaf.csr \
  -subj "/CN=${DOMAIN}/O=GSB SelfTest"
"${OPENSSL_BIN}" x509 -req -in leaf.csr \
  -CA i_old.pem -CAkey inter.key -CAcreateserial \
  -out leaf.pem -days 397 -extfile leaf.ext

# ---------------------------------------------------------------- convenience bundles
cp root_old.pem roots_old.pem
cp root_new.pem roots_new.pem

cat > MANIFEST.txt <<EOF
Generated by scripts/make_fixtures.sh at $(date -u +%Y-%m-%dT%H:%M:%SZ)
domain=${DOMAIN}

trust roots (group inputs):
  roots_old.pem / root_old.pem   -> group "legacy-terminals" trusts ROOT_OLD
  roots_new.pem / root_new.pem   -> group "new-terminals"   trusts ROOT_NEW

leaf:
  leaf.pem

candidate set "cross" (4):
  i_old.pem, i_newcross.pem, x_oldroot_by_new.pem, x_newroot_by_old.pem

candidate set "nocommon" (2):
  i_old.pem, i_newcross.pem
EOF

log "certificate summary"
for f in root_old root_new i_old i_newcross x_oldroot_by_new x_newroot_by_old leaf; do
  printf '%-22s ' "${f}.pem"
  "${OPENSSL_BIN}" x509 -in "${f}.pem" -noout -subject -issuer \
    | tr '\n' ' ' | sed 's/subject=//; s/issuer=/ | issuer=/'
  echo
done

log "DONE. fixtures in ${OUT}"
