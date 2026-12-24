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
ensure_key "$KMS_SIGNING_KEY_ID" \
    "[{\"TagKey\":\"_custom_id_\",\"TagValue\":\"$KMS_SIGNING_KEY_ID\"}]" \
    --description "token signing" --key-spec ECC_NIST_P256 --key-usage SIGN_VERIFY

if ! aws s3api head-bucket --bucket "$BUCKET" >/dev/null 2>&1; then
    aws s3api create-bucket --bucket "$BUCKET" >/dev/null
    echo "bucket $BUCKET created"
fi

aws s3 sync /static "s3://$BUCKET/static" --delete --cache-control no-cache --only-show-errors
echo "static files uploaded"

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

b64url() {
    base64 -w0 | tr '+/' '-_' | tr -d '='
}

aws kms get-public-key --key-id "$KMS_SIGNING_KEY_ID" --query PublicKey --output text | base64 -d >"$work/key.der"
if [ "$(wc -c <"$work/key.der")" -ne 91 ]; then
    echo "signing key is not an uncompressed P-256 public key" >&2
    exit 1
fi
x=$(tail -c 64 "$work/key.der" | head -c 32 | b64url)
y=$(tail -c 32 "$work/key.der" | b64url)

cat >"$work/jwks.json" <<EOF
{"keys":[{"kty":"EC","crv":"P-256","x":"$x","y":"$y","kid":"$TOKEN_KEY_ID","alg":"ES256","use":"sig"}]}
EOF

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
  "request_parameter_supported": false,
  "request_uri_parameter_supported": false,
  "claims_parameter_supported": false
}
EOF

aws s3api put-object --bucket "$BUCKET" --key jwks --body "$work/jwks.json" \
    --content-type application/json --cache-control "public, max-age=300" >/dev/null
aws s3api put-object --bucket "$BUCKET" --key .well-known/openid-configuration --body "$work/openid-configuration.json" \
    --content-type application/json --cache-control "public, max-age=300" >/dev/null
echo "jwks and openid-configuration uploaded"
