#!/bin/sh
# Runs the OpenID conformance suite's Basic OP and Config OP plans against the conformance
# box. Only the manually dispatched `conformance.yml` runs it; never run it on a workstation.
#
# usage: conformance/run.sh <suite-dir>
#   <suite-dir> holds the suite checked out at its pinned tag with target/fapi-test-suite.jar
#   built. Needs docker compose, openssl, python3, curl and a built conformance_box test.
#
# Everything lands in target/conformance/: `public/` is what the workflow uploads (the HTML
# reports and every log); `private/` holds the client secrets and the proxy token and is not.
set -eu
cd "$(dirname "$0")/.."
suite=$(cd "${1:?usage: conformance/run.sh <suite-dir>}" && pwd)
[ -f "$suite/target/fapi-test-suite.jar" ] || { echo "no suite jar in $suite/target" >&2; exit 2; }

out=$PWD/target/conformance
public=$out/public
private=$out/private
rm -rf "$out"
mkdir -p "$public/reports" "$public/box-logs" "$private/certs"
export SUITE_DIR="$suite" WORK="$private"
compose="docker compose -f conformance/compose.yml"
box_pid=''

# shellcheck disable=SC2329 # run by the trap
cleanup() {
  status=$?
  set +e
  $compose logs --no-color >"$public/suite-containers.log" 2>&1
  $compose down --volumes --timeout 5 >/dev/null 2>&1
  if [ -f "$out/config.json" ]; then
    # shellcheck disable=SC2046
    cp $(python3 -I -c 'import json,sys; print(*json.load(open(sys.argv[1]))["logs"])' "$out/config.json") "$public/box-logs/" 2>/dev/null
  fi
  [ -z "$box_pid" ] || kill "$box_pid" 2>/dev/null
  pkill -f 'target/debug/deps/conformance_box' 2>/dev/null
  pkill -f 'target/debug/niobiumm (signer|admin|front) ' 2>/dev/null
  exit "$status"
}
trap cleanup EXIT INT TERM

# 1. The box: the realm, two suite clients, the seeded member, and front with the conformance-suite shims.
cargo test -p niobiumm --features test-hooks --test conformance_box -- --ignored --nocapture \
  >"$public/box.log" 2>&1 &
box_pid=$!
waited=0
until [ -f "$out/config.json" ]; do
  kill -0 "$box_pid" 2>/dev/null || { echo "the box exited:" >&2; tail -n 30 "$public/box.log" >&2; exit 1; }
  [ "$waited" -lt 300 ] || { echo "the box was not ready in 300 s" >&2; exit 1; }
  sleep 1; waited=$((waited + 1))
done
cfg() { python3 -I -c 'import json,sys; d=json.load(open(sys.argv[1])); print(eval(sys.argv[2]))' "$out/config.json" "$1"; }
NBM_PROXY_TOKEN=$(cfg 'd["proxy_token"]')
export NBM_PROXY_TOKEN

# 2. The suite's services, the proxy and the suite's TLS certificate (it validates nothing:
#    see the README, Step 0 (b)).
openssl req -x509 -nodes -days 1 -newkey rsa:2048 -subj '/CN=localhost' \
  -keyout "$private/certs/tls.key" -out "$private/certs/tls.crt" 2>/dev/null
# The suite is served on 443 (a redirect URI has no port) and tells its server so.
sed -e 's/listen 8443 ssl;/listen 443 ssl;/' -e 's/X-Forwarded-Port 8443;/X-Forwarded-Port 443;/' \
  "$suite/nginx/nginx.conf" >"$private/nginx.conf"
$compose up -d
# Through the proxy and the relay to front: TLS, the token, the one X-Forwarded-For.
issuer=$(cfg 'd["issuer"]')
waited=0
until $compose exec -T caddy wget -q --no-check-certificate -O /dev/null "$issuer/.well-known/openid-configuration"; do
  [ "$waited" -lt 60 ] || { echo "the box is not reachable through the proxy" >&2; exit 1; }
  sleep 2; waited=$((waited + 2))
done

# 3. The two plans' configurations, from the templates.
render() {
  sed -e "s|@ISSUER@|$issuer|g" \
    -e "s|@CLIENT1_ID@|$(cfg 'd["clients"][0]["client_id"]')|" \
    -e "s|@CLIENT1_SECRET@|$(cfg 'd["clients"][0]["client_secret"]')|" \
    -e "s|@CLIENT2_ID@|$(cfg 'd["clients"][1]["client_id"]')|" \
    -e "s|@CLIENT2_SECRET@|$(cfg 'd["clients"][1]["client_secret"]')|" "$1" >"$2"
}
render conformance/basic-op.json.tmpl "$private/basic-op.json"
render conformance/config-op.json.tmpl "$private/config-op.json"

# 4. The plans, one after the other (they share an alias); a failure in the first does not
#    stop the second. The suite exits non-zero on anything outside the expected lists.
python3 -m venv "$private/venv"
"$private/venv/bin/pip" install --quiet httpx==0.28.1 pyparsing==3.2.3
export CONFORMANCE_DEV_MODE=1 CONFORMANCE_SERVER=https://localhost.emobix.co.uk/ \
  CONFORMANCE_SERVER_MTLS=https://localhost.emobix.co.uk:8444/
status=0
run_plan() {
  "$private/venv/bin/python" "$suite/scripts/run-test-plan.py" --no-parallel --verbose \
    --export-dir "$public/reports" \
    --expected-failures-file conformance/expected-failures.json \
    --expected-skips-file conformance/expected-skips.json "$@" || status=1
}
run_plan "oidcc-basic-certification-test-plan[server_metadata=discovery][client_registration=static_client]" "$private/basic-op.json"
run_plan "oidcc-config-certification-test-plan" "$private/config-op.json"
exit "$status"
