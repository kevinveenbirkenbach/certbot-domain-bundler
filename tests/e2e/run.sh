#!/bin/sh
# certbot is stubbed on purpose: a real ACME run would hit Let's Encrypt.
# Everything else here is the installed package doing its real work.
set -eu

fail() {
    echo "FAIL: $1" >&2
    exit 1
}

stub_certbot() {
    mkdir -p /tmp/bin
    printf '%s\n' "#!/bin/sh" "$1" >/tmp/bin/certbot
    chmod +x /tmp/bin/certbot
}

run_bundle() {
    env PATH="/tmp/bin:${PATH}" certbundle \
        --domains "$1" \
        --certbot-email admin@example.com \
        ${2:+--chunk-size} ${2:-} 2>&1
}

CERTBUNDLE="$(command -v certbundle)" || fail "certbundle is not on PATH after install"
echo "ok: certbundle installed at ${CERTBUNDLE}"

case "${CERTBUNDLE}" in
    /usr/local/bin/*) ;;
    *) fail "certbundle resolved to ${CERTBUNDLE}, outside the install prefix" ;;
esac
echo "ok: resolved from the installed package, not the source tree"

certbundle --help | grep -q "SAN certificates" || fail "--help does not describe the tool"
echo "ok: --help"

set +e
certbundle --domains a.example.com >/dev/null 2>&1
status=$?
set -e
[ "${status}" -eq 2 ] || fail "a missing --certbot-email exited ${status}, expected 2"
echo "ok: a missing --certbot-email exits 2"

set +e
output="$(env PATH=/nonexistent-bin "${CERTBUNDLE}" --domains a.example.com --certbot-email admin@example.com 2>&1)"
status=$?
set -e
[ "${status}" -eq 127 ] || fail "missing certbot exited ${status}, expected 127"
echo "${output}" | grep -q "required command 'certbot' is not installed" || fail "missing certbot message wrong"
if echo "${output}" | grep -q "Traceback"; then
    fail "missing certbot produced a traceback"
fi
echo "ok: missing certbot exits 127 with a clean message"

stub_certbot "exit 0"
set +e
output="$(run_bundle "a.example.com,b.example.com")"
status=$?
set -e
[ "${status}" -eq 0 ] || fail "a successful run exited ${status}, expected 0"
echo "${output}" | grep -q "\[UPDATED\] 1 chunk(s)" || fail "one updated chunk expected"
echo "${output}" | grep -qE "cert-name 'certbundle-[0-9a-f]{8}-00001'" || fail "certificate name does not match certbundle-<hash>-00001"
echo "ok: one SAN certificate per base domain, name is certbundle-<hash>-00001"

stub_certbot "echo 'too many certificates' >&2; exit 1"
set +e
output="$(run_bundle "a.example.com")"
status=$?
set -e
[ "${status}" -eq 0 ] || fail "a rate limited run exited ${status}, expected 0"
echo "${output}" | grep -q "\[SKIPPED:rate-limit\] 1 chunk(s)" || fail "rate limit was not classified as skipped"
echo "ok: a rate limited run is skipped, not failed"

stub_certbot "echo boom >&2; exit 1"
set +e
output="$(run_bundle "a.example.com")"
status=$?
set -e
[ "${status}" -eq 1 ] || fail "a failing run exited ${status}, expected 1"
echo "${output}" | grep -q "\[FAILED\] 1 chunk(s)" || fail "the failure was not reported"
echo "ok: an unknown certbot error fails the run with exit 1"

stub_certbot "exit 0"
set +e
output="$(run_bundle "a.example.com,b.example.com" 1)"
status=$?
set -e
[ "${status}" -eq 0 ] || fail "a chunked run exited ${status}, expected 0"
echo "${output}" | grep -q "\[UPDATED\] 2 chunk(s)" || fail "--chunk-size 1 should produce two chunks"
echo "${output}" | grep -q "00002" || fail "the second chunk is not numbered 00002"
echo "ok: --chunk-size splits one group into consecutively numbered certificates"

command -v certbot >/dev/null || fail "certbot is missing from the image"
echo "ok: real certbot present at $(command -v certbot)"

# Point the real certbot at a closed port: it parses every argument first and
# only then fails to connect. An argv the refactor broke would be rejected by
# argparse instead, which is exactly what this distinguishes.
mkdir -p /etc/letsencrypt /var/lib/letsencrypt
printf 'server = http://127.0.0.1:1/dir\n' >/etc/letsencrypt/cli.ini

assert_certbot_accepted_argv() {
    if echo "$1" | grep -qE "unrecognized arguments|error: argument|invalid choice"; then
        fail "real certbot rejected the generated argv: $1"
    fi
}

set +e
output="$(certbundle --domains a.example.com,b.example.com --certbot-email admin@example.com 2>&1)"
status=$?
set -e
assert_certbot_accepted_argv "${output}"
[ "${status}" -eq 1 ] || fail "the unreachable ACME server exited ${status}, expected 1"
echo "ok: real certbot accepts the webroot argv and fails only on the connection"

printf 'dns_cloudflare_api_token = dummy\n' >/tmp/creds.ini
chmod 600 /tmp/creds.ini

set +e
output="$(certbundle --domains a.example.com --certbot-email admin@example.com \
    --certbot-acme-challenge-method cloudflare \
    --certbot-credentials-file /tmp/creds.ini \
    --certbot-dns-propagation-seconds 10 2>&1)"
status=$?
set -e
assert_certbot_accepted_argv "${output}"
echo "ok: real certbot accepts the dns-cloudflare argv"

set +e
output="$(certbundle --domains a.example.com --certbot-email admin@example.com --mode-test 2>&1)"
status=$?
set -e
assert_certbot_accepted_argv "${output}"
echo "${output}" | grep -q -- "--test-cert" || fail "--mode-test did not add --test-cert"
echo "ok: real certbot accepts the staging argv"

echo "ALL E2E CHECKS PASSED"
