#!/usr/bin/env bash
# Generates the TEST-ONLY TLS fixtures used by the gateway, vault, node and
# assembler test suites: a CA plus a server and a client certificate, all
# ECDSA P-256. The keys are not secret and must never be used in a deployment.
#
# Usage:
#   scripts/gen-test-fixtures.sh            # create any missing fixtures
#   scripts/gen-test-fixtures.sh --force    # regenerate all fixtures
#   scripts/gen-test-fixtures.sh OUT_DIR    # write to OUT_DIR instead
#
# The generated *.pem and *.key files are gitignored. Do not commit them.

set -euo pipefail

# Git Bash would rewrite the /CN=... subjects into Windows paths. This only
# affects Git Bash, so it is a no-op elsewhere.
export MSYS_NO_PATHCONV=1

FORCE=0
OUT=""
for arg in "$@"; do
  case "$arg" in
    --force) FORCE=1 ;;
    -h|--help)
      sed -n '2,12p' "$0"
      exit 0
      ;;
    *) OUT="$arg" ;;
  esac
done

# pwd -W gives a Windows path under Git Bash, which the Windows openssl needs.
# On Linux it is not available and plain pwd is used.
REPO_ROOT="$(cd "$(dirname "$0")/.." && (pwd -W 2>/dev/null || pwd))"
OUT="${OUT:-$REPO_ROOT/crates/tpt-shatter-gateway/tests/fixtures}"
mkdir -p "$OUT"

FILES=(ca.key ca.pem server.key server.pem client.key client.pem)

if [[ "$FORCE" -eq 0 ]]; then
  all_present=1
  for f in "${FILES[@]}"; do
    [[ -f "$OUT/$f" ]] || all_present=0
  done
  if [[ "$all_present" -eq 1 ]]; then
    echo "Test fixtures already present in $OUT (use --force to regenerate)."
    exit 0
  fi
fi

command -v openssl >/dev/null 2>&1 || {
  echo "error: openssl is required to generate test fixtures" >&2
  exit 1
}

# Work under target/ rather than /tmp: some openssl builds (Windows) cannot
# open /tmp paths. target/ is gitignored.
mkdir -p "$REPO_ROOT/target"
WORK="$(mktemp -d "$REPO_ROOT/target/fixtures.XXXXXX")"
trap 'rm -rf "${WORK:?}"' EXIT

DAYS=36500
SUBJECT_PREFIX="/CN=tpt-shatter test"

cat > "$WORK/server.ext" <<'EOF'
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=serverAuth,clientAuth
subjectAltName=DNS:localhost,IP:127.0.0.1
authorityKeyIdentifier=keyid
EOF

cat > "$WORK/client.ext" <<'EOF'
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=clientAuth
authorityKeyIdentifier=keyid
EOF

# PKCS#8 keys, matching what the Rust loaders expect.
new_key() {
  openssl ecparam -name prime256v1 -genkey -noout -out "$WORK/$1.sec1"
  openssl pkcs8 -topk8 -nocrypt -in "$WORK/$1.sec1" -out "$OUT/$1.key"
}

# CA: self-signed.
new_key ca
openssl req -x509 -new -key "$OUT/ca.key" -subj "$SUBJECT_PREFIX CA" \
  -days "$DAYS" -sha256 \
  -addext "basicConstraints=critical,CA:TRUE" \
  -addext "keyUsage=critical,keyCertSign,cRLSign" \
  -addext "subjectKeyIdentifier=hash" -out "$OUT/ca.pem"

# Leaf certificates signed by the CA.
for name in server client; do
  new_key "$name"
  openssl req -new -key "$OUT/$name.key" -subj "$SUBJECT_PREFIX $name" \
    -out "$WORK/$name.csr"
  openssl x509 -req -in "$WORK/$name.csr" \
    -CA "$OUT/ca.pem" -CAkey "$OUT/ca.key" -CAcreateserial \
    -days "$DAYS" -sha256 -extfile "$WORK/$name.ext" -out "$OUT/$name.pem"
done

# The serial file is written next to the CA; it is not a fixture.
rm -f -- "${OUT:?}/ca.srl"

openssl verify -CAfile "$OUT/ca.pem" "$OUT/server.pem" "$OUT/client.pem"
echo "Generated test fixtures in $OUT"
