#!/bin/sh
# Fresh-install end-to-end test: what a brand-new user gets from the install
# script, on a clean machine with no GitHub token. Every step must pass.
#
#   INSTALL_SCRIPT  path to install.sh (default: fetch https://capframe.ai/install)
#   FIXTURES        dir holding inventory.json (default: dir of this script)
set -u
FIXTURES=${FIXTURES:-$(cd "$(dirname "$0")" && pwd)}
fails=0
step() {
    name=$1; shift
    if out=$("$@" 2>&1); then
        echo "PASS  $name"
    else
        echo "FAIL  $name"
        printf '%s\n' "$out" | tail -5 | sed 's/^/      /'
        fails=$((fails + 1))
    fi
}

if [ -n "${INSTALL_SCRIPT:-}" ]; then
    step "install script (local $INSTALL_SCRIPT)" sh "$INSTALL_SCRIPT"
else
    step "install script (capframe.ai/install)" sh -c 'curl -fsSL https://capframe.ai/install | sh'
fi
PATH="$HOME/.capframe/bin:$PATH"; export PATH

step "capframe starts" capframe --version
step "capframe install (pinned modules)" capframe install
step "doctor: find/bind/guard all OK" sh -c '[ "$(capframe doctor | grep -cE "^[[:space:]]+(find|bind|guard)[[:space:]]+OK")" -eq 3 ]'

work=$(mktemp -d); cp "$FIXTURES/inventory.json" "$work/"
cat > "$work/policy.yaml" <<'YAML'
rules:
  - id: no-evil
    tool: send_email
    deny_when:
      - arg: to
        op: contains
        value: "@evil.com"
    reason: "exfil"
YAML
cd "$work" || exit 1

step "find writes findings" sh -c 'capframe find inventory.json && grep -q "\"findings\"" capframe.findings.json'
CAPNAGENT_KEY=$(capnagent keygen | tail -1); export CAPNAGENT_KEY
step "bind mints a token" sh -c 'capframe bind --agent e2e --tools read_file --limit max_refund=50 --ttl 1h | grep -qE "^eyJ"'
step "guard denies exfil" sh -c "capframe guard evaluate policy.yaml send_email '{\"to\":\"x@evil.com\"}' | grep -q '\"allowed\": false'"
step "guard allows clean call" sh -c "capframe guard evaluate policy.yaml send_email '{\"to\":\"x@ok.com\"}' | grep -q '\"allowed\": true'"
step "report renders html" sh -c 'capframe report --findings capframe.findings.json --format html --out report.html && [ -s report.html ]'

echo
if [ "$fails" -gt 0 ]; then echo "$fails step(s) failed"; exit 1; fi
echo "all steps passed"
