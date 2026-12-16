#!/usr/bin/env bash
set -euo pipefail

if (($# < 1)); then
	printf 'usage: %s <refresh token> [curl options]\n' "$0" >&2
	exit 2
fi

origin=${ORIGIN:-https://bruger.test:8000}
client_id=${CLIENT_ID:-bG9jYWwtY2xpZW50}
client_secret=${CLIENT_SECRET:-local-secret}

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
	--data-urlencode "grant_type=refresh_token" \
	--data-urlencode "refresh_token=$1" \
	"${@:2}" \
	"$origin/token"
