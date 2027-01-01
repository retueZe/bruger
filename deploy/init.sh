#!/bin/bash
set -euo pipefail

ensure_key() {
    local id=$1 tags=$2
    shift 2
    if aws kms describe-key --key-id "$id" >/dev/null 2>&1; then
        echo "kms key $id exists"
    else
        aws kms create-key "$@" --tags "$tags" >/dev/null
        echo "kms key $id created"
    fi
}

ensure_key "$KMS_DATA_KEY_ID" \
    "[{\"TagKey\":\"_custom_id_\",\"TagValue\":\"$KMS_DATA_KEY_ID\"},{\"TagKey\":\"_custom_key_material_\",\"TagValue\":\"$DATA_KEY_MATERIAL\"}]" \
    --description "data encryption"
ensure_key "$KMS_MAC_KEY_ID" \
    "[{\"TagKey\":\"_custom_id_\",\"TagValue\":\"$KMS_MAC_KEY_ID\"},{\"TagKey\":\"_custom_key_material_\",\"TagValue\":\"$MAC_KEY_MATERIAL\"}]" \
    --description "email lookup" --key-spec HMAC_256 --key-usage GENERATE_VERIFY_MAC
IFS=, read -ra signing_keys <<<"$TOKEN_SIGNING_KEYS"
for signing_key in "${signing_keys[@]}"; do
    id=${signing_key#*=}
    ensure_key "$id" \
        "[{\"TagKey\":\"_custom_id_\",\"TagValue\":\"$id\"}]" \
        --description "token signing" --key-spec ECC_NIST_P256 --key-usage SIGN_VERIFY
done

if ! aws s3api head-bucket --bucket "$BUCKET" >/dev/null 2>&1; then
    aws s3api create-bucket --bucket "$BUCKET" >/dev/null
    echo "bucket $BUCKET created"
fi

aws s3 sync /static "s3://$BUCKET/static" --delete --cache-control no-cache --only-show-errors
echo "static files uploaded"

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

cat >"$work/openid-configuration.json" <<EOF
{
  "issuer": "$ORIGIN",
  "authorization_endpoint": "$ORIGIN/authorize",
  "token_endpoint": "$ORIGIN/token",
  "userinfo_endpoint": "$ORIGIN/userinfo",
  "revocation_endpoint": "$ORIGIN/revoke",
  "jwks_uri": "$ORIGIN/jwks",
  "response_types_supported": ["code"],
  "response_modes_supported": ["query"],
  "grant_types_supported": ["authorization_code", "refresh_token"],
  "subject_types_supported": ["public"],
  "id_token_signing_alg_values_supported": ["ES256"],
  "scopes_supported": ["openid", "email"],
  "claims_supported": ["iss", "sub", "aud", "iat", "exp", "nonce", "auth_time", "email", "email_verified"],
  "token_endpoint_auth_methods_supported": ["client_secret_basic", "client_secret_post"],
  "revocation_endpoint_auth_methods_supported": ["client_secret_basic", "client_secret_post"],
  "code_challenge_methods_supported": ["S256"],
  "authorization_response_iss_parameter_supported": true,
  "request_parameter_supported": false,
  "request_uri_parameter_supported": false,
  "claims_parameter_supported": false
}
EOF

aws s3api put-object --bucket "$BUCKET" --key .well-known/openid-configuration --body "$work/openid-configuration.json" \
    --content-type application/json --cache-control "public, max-age=300" >/dev/null
echo "openid-configuration uploaded"

jwks
