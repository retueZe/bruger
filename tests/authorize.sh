#!/usr/bin/env bash
set -euo pipefail

origin=${ORIGIN:-https://bruger.test:8000}
client_id=${CLIENT_ID:-bG9jYWwtY2xpZW50}
redirect_uri=${REDIRECT_URI:-https://test.bruger.test:9000/callback}
verifier_file=${VERIFIER_FILE:-${TMPDIR:-/tmp}/bruger-code-verifier}

base64url() {
	openssl base64 -A | tr '+/' '-_' | tr -d '=\r\n'
}

urlencode() {
	local LC_ALL=C value=$1 encoded='' char i
	for ((i = 0; i < ${#value}; i++)); do
		char=${value:i:1}
		case $char in
		[A-Za-z0-9._~-]) encoded+=$char ;;
		*)
			printf -v char '%%%02X' "'$char"
			encoded+=$char
			;;
		esac
	done
	printf '%s' "$encoded"
}

verifier=$(openssl rand 32 | base64url)
challenge=$(printf '%s' "$verifier" | openssl dgst -sha256 -binary | base64url)
state=$(openssl rand 16 | base64url)
nonce=$(openssl rand 16 | base64url)

(umask 077 && printf '%s\n' "$verifier" >"$verifier_file")

printf '%s/authorize?client_id=%s&redirect_uri=%s&response_type=code&scope=%s&code_challenge=%s&code_challenge_method=S256&state=%s&nonce=%s\n' \
	"$origin" \
	"$(urlencode "$client_id")" \
	"$(urlencode "$redirect_uri")" \
	"$(urlencode "openid email")" \
	"$challenge" \
	"$state" \
	"$nonce"
