#!/usr/bin/env bash
set -euo pipefail

if (($# < 1)); then
	printf 'usage: %s <authorization code> [curl options]\n' "$0" >&2
	exit 2
fi

origin=${ORIGIN:-https://bruger.test:8000}
client_id=${CLIENT_ID:-bG9jYWwtY2xpZW50}
client_secret=${CLIENT_SECRET:-local-secret}
redirect_uri=${REDIRECT_URI:-https://test.bruger.test:9000/callback}
verifier_file=${VERIFIER_FILE:-${TMPDIR:-/tmp}/bruger-code-verifier}

if [[ ! -s $verifier_file ]]; then
	printf 'no code verifier in %s: run authorize.sh first\n' "$verifier_file" >&2
	exit 1
fi
verifier=$(tr -d '\r\n' <"$verifier_file")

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

exec curl -sS --fail-with-body --ssl-revoke-best-effort \
	-u "$(urlencode "$client_id"):$(urlencode "$client_secret")" \
	--data-urlencode "grant_type=authorization_code" \
	--data-urlencode "code=$1" \
	--data-urlencode "redirect_uri=$redirect_uri" \
	--data-urlencode "code_verifier=$verifier" \
	"${@:2}" \
	"$origin/token"
