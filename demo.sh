#!/usr/bin/env bash
# Shows one allowed request and one blocked request. Start the gateway first (see README).
set -euo pipefail
: "${SENTINEL_DEMO_APP_TOKEN:?set SENTINEL_DEMO_APP_TOKEN first}"
BASE="${SENTINEL_URL:-http://127.0.0.1:8080}"

echo "demo-app asks for /v1/status (allowed by policy):"
curl -s -w "\nHTTP %{http_code}\n" -H "Authorization: Bearer $SENTINEL_DEMO_APP_TOKEN" "$BASE/proxy/v1/status"

echo
echo "demo-app asks for /v1/users (not allowed by policy):"
curl -s -w "\nHTTP %{http_code}\n" -H "Authorization: Bearer $SENTINEL_DEMO_APP_TOKEN" "$BASE/proxy/v1/users"

echo
echo "No token at all:"
curl -s -w "\nHTTP %{http_code}\n" "$BASE/proxy/v1/status"
