#!/usr/bin/env bash
set -euo pipefail

if (($# < 1)); then
	printf 'usage: %s <access token> [curl options]\n' "$0" >&2
	exit 2
fi

origin=${ORIGIN:-https://bruger.test:8000}

exec curl -sS --fail-with-body --ssl-revoke-best-effort \
	-H "Authorization: Bearer $1" \
	"${@:2}" \
	"$origin/userinfo"
