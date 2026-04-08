# Hidden API Endpoint Discovery

## Overview
API endpoint discovery maps the full surface area of a target's programmatic interfaces by combining web crawling, JavaScript static analysis, documentation probing, and brute-force path enumeration. Modern web applications rely on APIs extensively, and developers frequently leave undocumented, debug, or deprecated endpoints exposed. Discovering these hidden endpoints often reveals authentication bypasses, data exposure, and functionality not intended for public access. This playbook covers REST, GraphQL, and gRPC discovery techniques.

## Prerequisites
```bash
# Katana — fast web crawler from ProjectDiscovery
go install github.com/projectdiscovery/katana/cmd/katana@latest

# jsluice — JavaScript static analysis for URLs
go install github.com/BishopFox/jsluice/cmd/jsluice@latest

# LinkFinder alternative
pip install linkfinder --break-system-packages 2>/dev/null

# httpx for probing
go install github.com/projectdiscovery/httpx/cmd/httpx@latest

# ffuf — fast web fuzzer
go install github.com/ffuf/ffuf/v2@latest

# API wordlists
wget -q https://raw.githubusercontent.com/danielmiessler/SecLists/master/Discovery/Web-Content/api/api-endpoints.txt \
  -O /workspace/api_wordlist.txt
wget -q https://raw.githubusercontent.com/danielmiessler/SecLists/master/Discovery/Web-Content/common.txt \
  -O /workspace/common_wordlist.txt

sudo apt-get install -y curl jq

mkdir -p /workspace/output
```

## Phase 1: Deep Crawling with Katana
```bash
TARGET=TARGET

echo "[*] Deep crawling $TARGET with Katana"

# Headless crawl with JavaScript rendering
katana -u "https://${TARGET}" \
  -js-crawl \
  -headless \
  -depth 5 \
  -known-files all \
  -form-fill \
  -silent \
  | tee /workspace/output/${TARGET}_katana_all.txt

# Filter API-like paths
grep -iE "(api|v[0-9]|graphql|rest|json|xml|endpoint|webhook|callback)" \
  /workspace/output/${TARGET}_katana_all.txt \
  | sort -u \
  | tee /workspace/output/${TARGET}_katana_api_paths.txt

echo "[*] Total crawled URLs: $(wc -l < /workspace/output/${TARGET}_katana_all.txt)"
echo "[*] API-like paths: $(wc -l < /workspace/output/${TARGET}_katana_api_paths.txt)"

# Extract unique path patterns
awk -F'/' '{for(i=4;i<=NF;i++) printf "/%s",$i; print ""}' \
  /workspace/output/${TARGET}_katana_all.txt \
  | sort -u \
  | tee /workspace/output/${TARGET}_unique_paths.txt
```

## Phase 2: JavaScript Analysis for Hidden Endpoints
```bash
TARGET=TARGET

echo "[*] Extracting endpoints from JavaScript files"

# Collect all JS file URLs from the crawl
grep -iE '\.js(\?|$)' /workspace/output/${TARGET}_katana_all.txt \
  | sort -u \
  | tee /workspace/output/${TARGET}_js_files.txt

# Download and analyze each JS file with jsluice
> /workspace/output/${TARGET}_jsluice_urls.txt
while IFS= read -r jsurl; do
  echo "[*] Analyzing: $jsurl"
  curl -sL "$jsurl" 2>/dev/null | jsluice urls \
    >> /workspace/output/${TARGET}_jsluice_urls.txt
done < /workspace/output/${TARGET}_js_files.txt

# Parse jsluice output for unique endpoints
cat /workspace/output/${TARGET}_jsluice_urls.txt \
  | jq -r '.url' 2>/dev/null \
  | sort -u \
  | tee /workspace/output/${TARGET}_js_endpoints.txt

echo "[*] Endpoints from JS analysis: $(wc -l < /workspace/output/${TARGET}_js_endpoints.txt)"

# Extract secrets and API keys from JS
> /workspace/output/${TARGET}_jsluice_secrets.txt
while IFS= read -r jsurl; do
  curl -sL "$jsurl" 2>/dev/null | jsluice secrets \
    >> /workspace/output/${TARGET}_jsluice_secrets.txt
done < /workspace/output/${TARGET}_js_files.txt

SECRETS_COUNT=$(wc -l < /workspace/output/${TARGET}_jsluice_secrets.txt)
if [ "$SECRETS_COUNT" -gt 0 ]; then
  echo "[!] Potential secrets found: $SECRETS_COUNT"
  cat /workspace/output/${TARGET}_jsluice_secrets.txt
fi

# LinkFinder as alternative
python3 -m linkfinder -i "https://${TARGET}" -o cli 2>/dev/null \
  | tee /workspace/output/${TARGET}_linkfinder.txt
```

## Phase 3: Swagger / OpenAPI Documentation Discovery
```bash
TARGET=TARGET

echo "[*] Probing for API documentation endpoints"

# Common Swagger/OpenAPI paths
SWAGGER_PATHS=(
  "/swagger.json"
  "/swagger/v1/swagger.json"
  "/swagger-ui.html"
  "/swagger-ui/"
  "/api-docs"
  "/api-docs.json"
  "/v1/api-docs"
  "/v2/api-docs"
  "/v3/api-docs"
  "/openapi.json"
  "/openapi.yaml"
  "/openapi/v3"
  "/docs"
  "/redoc"
  "/api/docs"
  "/api/swagger"
  "/api/openapi"
  "/api/schema"
  "/_catalog"
  "/api/v1/swagger.json"
  "/api/v2/swagger.json"
)

echo "=== Swagger/OpenAPI Discovery ===" > /workspace/output/${TARGET}_api_docs.txt

for path in "${SWAGGER_PATHS[@]}"; do
  STATUS=$(curl -sk -o /dev/null -w "%{http_code}" "https://${TARGET}${path}" 2>/dev/null)
  if [ "$STATUS" = "200" ]; then
    echo "[+] FOUND: https://${TARGET}${path} (HTTP $STATUS)"
    echo "FOUND: https://${TARGET}${path}" >> /workspace/output/${TARGET}_api_docs.txt

    # Download the spec if JSON
    if echo "$path" | grep -qiE "\.json$|api-docs$|openapi"; then
      curl -sk "https://${TARGET}${path}" 2>/dev/null \
        > "/workspace/output/${TARGET}_apispec_$(echo $path | tr '/' '_').json"
    fi
  elif [ "$STATUS" = "301" ] || [ "$STATUS" = "302" ]; then
    echo "[~] REDIRECT: https://${TARGET}${path} (HTTP $STATUS)"
  fi
done | tee -a /workspace/output/${TARGET}_api_docs.txt

# Extract endpoints from downloaded OpenAPI specs
for spec in /workspace/output/${TARGET}_apispec_*.json; do
  [ -f "$spec" ] || continue
  echo "[*] Parsing spec: $spec"
  cat "$spec" | jq -r '.paths | keys[]' 2>/dev/null
done | sort -u | tee /workspace/output/${TARGET}_openapi_endpoints.txt

echo "[*] Endpoints from API specs: $(wc -l < /workspace/output/${TARGET}_openapi_endpoints.txt)"
```

## Phase 4: GraphQL Endpoint Probing
```bash
TARGET=TARGET

echo "[*] Probing for GraphQL endpoints"

GRAPHQL_PATHS=(
  "/graphql"
  "/graphql/v1"
  "/api/graphql"
  "/graphiql"
  "/altair"
  "/playground"
  "/gql"
  "/query"
  "/v1/graphql"
  "/v2/graphql"
)

INTROSPECTION_QUERY='{"query":"{ __schema { types { name } } }"}'

echo "=== GraphQL Discovery ===" > /workspace/output/${TARGET}_graphql.txt

for path in "${GRAPHQL_PATHS[@]}"; do
  # Test with introspection query
  RESPONSE=$(curl -sk -X POST "https://${TARGET}${path}" \
    -H "Content-Type: application/json" \
    -d "$INTROSPECTION_QUERY" 2>/dev/null)

  if echo "$RESPONSE" | jq -e '.data.__schema' >/dev/null 2>&1; then
    echo "[+] GraphQL with INTROSPECTION ENABLED: https://${TARGET}${path}"
    echo "INTROSPECTION: https://${TARGET}${path}" >> /workspace/output/${TARGET}_graphql.txt

    # Full schema introspection
    FULL_QUERY='{"query":"{ __schema { queryType { name } mutationType { name } types { name kind fields { name type { name kind ofType { name } } } } } }"}'
    curl -sk -X POST "https://${TARGET}${path}" \
      -H "Content-Type: application/json" \
      -d "$FULL_QUERY" 2>/dev/null \
      | jq '.' > /workspace/output/${TARGET}_graphql_schema.json

    # Extract type names
    cat /workspace/output/${TARGET}_graphql_schema.json \
      | jq -r '.data.__schema.types[] | select(.kind == "OBJECT") | .name' \
      | tee /workspace/output/${TARGET}_graphql_types.txt

    # Extract query and mutation names
    cat /workspace/output/${TARGET}_graphql_schema.json \
      | jq -r '.data.__schema.types[] | select(.fields != null) | .fields[].name' \
      | sort -u | tee /workspace/output/${TARGET}_graphql_fields.txt

  elif echo "$RESPONSE" | grep -qi "graphql\|query\|must provide"; then
    echo "[+] GraphQL endpoint (introspection DISABLED): https://${TARGET}${path}"
    echo "NO_INTROSPECTION: https://${TARGET}${path}" >> /workspace/output/${TARGET}_graphql.txt
  fi
done | tee -a /workspace/output/${TARGET}_graphql.txt
```

## Phase 5: API Versioning Detection
```bash
TARGET=TARGET

echo "[*] Detecting API versions"

# Probe common versioning patterns
echo "=== API Versioning ===" > /workspace/output/${TARGET}_api_versions.txt

# URL path versioning
for v in v1 v2 v3 v4 v5 v0 v1.0 v1.1 v2.0 v2.1; do
  for base in /api /"" /rest /service; do
    URL="https://${TARGET}${base}/${v}/"
    STATUS=$(curl -sk -o /dev/null -w "%{http_code}" "$URL" 2>/dev/null)
    if [ "$STATUS" != "404" ] && [ "$STATUS" != "000" ]; then
      echo "[+] $URL -> HTTP $STATUS"
    fi
  done
done | tee -a /workspace/output/${TARGET}_api_versions.txt

# Header-based versioning
for v in 1 2 3; do
  RESPONSE=$(curl -sk -w "\n%{http_code}" "https://${TARGET}/api/" \
    -H "Accept: application/vnd.api+json; version=${v}" 2>/dev/null)
  STATUS=$(echo "$RESPONSE" | tail -1)
  if [ "$STATUS" != "404" ] && [ "$STATUS" != "406" ] && [ "$STATUS" != "000" ]; then
    echo "[+] Header version ${v}: HTTP $STATUS"
  fi
done | tee -a /workspace/output/${TARGET}_api_versions.txt

echo "[*] API versions discovered: $(grep -c '\[+\]' /workspace/output/${TARGET}_api_versions.txt)"
```

## Phase 6: Wordlist-Based Path Brute-Force
```bash
TARGET=TARGET

echo "[*] Brute-forcing API paths with ffuf"

# General API path fuzzing
ffuf -u "https://${TARGET}/api/FUZZ" \
  -w /workspace/api_wordlist.txt \
  -mc 200,201,301,302,401,403,405 \
  -t 50 \
  -o /workspace/output/${TARGET}_ffuf_api.json \
  -of json \
  -s | tee /workspace/output/${TARGET}_ffuf_api.txt

# Common paths fuzzing
ffuf -u "https://${TARGET}/FUZZ" \
  -w /workspace/common_wordlist.txt \
  -mc 200,201,301,302,401,403 \
  -t 50 \
  -o /workspace/output/${TARGET}_ffuf_common.json \
  -of json \
  -s | tee /workspace/output/${TARGET}_ffuf_common.txt

# Parse ffuf JSON results
cat /workspace/output/${TARGET}_ffuf_api.json \
  | jq -r '.results[] | "\(.status) \(.url) [\(.length) bytes]"' 2>/dev/null \
  | sort | tee /workspace/output/${TARGET}_ffuf_parsed.txt

# Combine all discovered endpoints
cat /workspace/output/${TARGET}_katana_api_paths.txt \
    /workspace/output/${TARGET}_js_endpoints.txt \
    /workspace/output/${TARGET}_openapi_endpoints.txt \
    /workspace/output/${TARGET}_ffuf_parsed.txt \
  2>/dev/null | sort -u > /workspace/output/${TARGET}_all_endpoints.txt

echo "[*] Total unique endpoints discovered: $(wc -l < /workspace/output/${TARGET}_all_endpoints.txt)"

# Probe all discovered endpoints for live status
cat /workspace/output/${TARGET}_all_endpoints.txt \
  | grep -oP 'https?://[^\s]+' \
  | httpx -silent -status-code -content-length \
  | tee /workspace/output/${TARGET}_endpoints_live.txt
```

## Report Template
```
Target: TARGET
Date: $(date -u +"%Y-%m-%d %H:%M UTC")
Technique: Hidden API Endpoint Discovery

=== Crawling Results ===
Total URLs Crawled:        ___
API-Like Paths:            ___
JavaScript Files Analyzed: ___

=== JavaScript Analysis ===
Endpoints from JS:         ___
Secrets/Keys Found:        ___

=== API Documentation ===
Swagger/OpenAPI Found:     [YES / NO]
Spec URL:                  ___
Documented Endpoints:      ___

=== GraphQL ===
GraphQL Endpoint Found:    [YES / NO]
Introspection Enabled:     [YES / NO]
Types Discovered:          ___
Fields Discovered:         ___

=== API Versioning ===
Versions Found:            ___
[List discovered versions]

=== Brute-Force Results ===
Paths Tested:              ___
New Endpoints Found:       ___

=== Total Endpoints ===
Combined Unique Endpoints: ___

=== Critical Findings ===
[List exposed API keys, enabled introspection, unauthenticated endpoints]

=== Output Files ===
- /workspace/output/TARGET_katana_all.txt
- /workspace/output/TARGET_js_endpoints.txt
- /workspace/output/TARGET_jsluice_secrets.txt
- /workspace/output/TARGET_api_docs.txt
- /workspace/output/TARGET_graphql_schema.json
- /workspace/output/TARGET_ffuf_api.json
- /workspace/output/TARGET_all_endpoints.txt
```
