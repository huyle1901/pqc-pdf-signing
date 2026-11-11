#!/usr/bin/env bash
# Live demo: post-quantum PDF signing, tamper detection, and why a trusted key matters.
# Usage: bash scripts/demo.sh [--auto]      (--auto: no pauses, does not open the PDF)
# Works fully offline. Output goes to $DEMO_DIR (default: ./demo, gitignored).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DEMO_DIR="${DEMO_DIR:-${ROOT}/demo}"
AUTO=0
[[ "${1:-}" == "--auto" ]] && AUTO=1

PQC=(uv run --project "${ROOT}" --quiet pqc-pdf)

step() {
  echo
  echo "================================================================"
  echo "  $*"
  echo "================================================================"
  if [[ ${AUTO} -eq 0 ]]; then read -r -p "  [Enter] to run..." _; fi
}

run() {
  echo "\$ pqc-pdf $*"
  set +e
  "${PQC[@]}" "$@"
  local code=$?
  set -e
  echo "(exit code ${code})"
}

open_pdf() {
  if [[ ${AUTO} -eq 0 ]] && command -v open >/dev/null 2>&1; then open "$1"; fi
}

# Only ever clear a directory this script created (marker file) or an empty one.
MARKER=".pqc-demo-workspace"
if [[ -d "${DEMO_DIR}" && -n "$(ls -A "${DEMO_DIR}")" ]]; then
  if [[ ! -f "${DEMO_DIR}/${MARKER}" ]]; then
    echo "refusing to clear ${DEMO_DIR}: it is not a demo workspace (no ${MARKER})." >&2
    echo "Set DEMO_DIR to a new or empty directory." >&2
    exit 1
  fi
  find "${DEMO_DIR}" -mindepth 1 -delete
fi
mkdir -p "${DEMO_DIR}"
touch "${DEMO_DIR}/${MARKER}"
cd "${DEMO_DIR}"

step "1. Create the contract (Total contract value: 1,000,000 VND)"
run fixtures --out . --contract-only
open_pdf contract_demo.pdf

step "2. Alice generates an ML-DSA-65 key pair (FIPS 204, NIST level 3)"
run keygen --alg ML-DSA-65 --out alice

step "3. Alice signs the contract (signature appended as an incremental update)"
run sign contract_demo.pdf --key alice.key.json --out contract_signed.pdf

step "4. Bob verifies with Alice's trusted public key -> VALID"
run verify contract_signed.pdf --trusted-key alice.pub.json

step "5. Mallory edits 1 field in the signed bytes: 1,000,000 -> 9,000,000"
run tamper contract_signed.pdf --out contract_tampered.pdf
open_pdf contract_tampered.pdf

step "6. Bob verifies the tampered file -> INVALID_SIGNATURE"
run verify contract_tampered.pdf --trusted-key alice.pub.json

step "7. Smarter Mallory: edit the amount AND re-sign with her own new key"
run attack-resign contract_signed.pdf --out contract_forged.pdf --attacker-key-out mallory

step "8. Bob verifies with ALICE's trusted key -> UNTRUSTED_SIGNER"
run verify contract_forged.pdf --trusted-key alice.pub.json
echo
echo "  The forged signature is mathematically valid with the key embedded in the file."
echo "  Only a key Bob already trusts (pinned key, or a CA/PKI) exposes the forgery."

step "9. Same contract, signed with SLH-DSA-SHA2-256s (FIPS 205, NIST level 5)"
run keygen --alg SLH-DSA-SHA2-256s --out alice_slh
run sign contract_demo.pdf --key alice_slh.key.json --out contract_signed_slh.pdf
run verify contract_signed_slh.pdf --trusted-key alice_slh.pub.json
echo
ls -l contract_demo.pdf contract_signed.pdf contract_signed_slh.pdf | awk '{print "  " $5 "\t" $9}'

step "10. PKI: a notary CA (ML-DSA-87) certifies Alice's key"
run ca-init --alg ML-DSA-87 --out notary_ca
run ca-issue --ca notary_ca.key.json --subject Alice --pub alice.pub.json --out alice.cert.json

step "11. Alice signs with her certificate; Bob trusts only the CA -> VALID (signer: Alice)"
run sign contract_demo.pdf --key alice.key.json --cert alice.cert.json --out contract_signed_ca.pdf
run verify contract_signed_ca.pdf --ca notary_ca.pub.json

step "12. Mallory's forgery has no certificate from the CA -> UNTRUSTED_SIGNER"
run attack-resign contract_signed_ca.pdf --out contract_forged_ca.pdf
run verify contract_forged_ca.pdf --ca notary_ca.pub.json

echo
echo "Demo finished. Files are in ${DEMO_DIR}"
