# Deep Web Technology Stack Profiling

## Overview
Web technology profiling identifies the complete software stack powering a target application — web servers, programming languages, frameworks, CMS platforms, JavaScript libraries, analytics tools, and third-party services. Accurate fingerprinting reveals known vulnerabilities tied to specific versions, default credentials for CMS platforms, and attack vectors unique to the identified technology stack. This playbook combines passive header analysis with active scanning tools for comprehensive coverage.

## Prerequisites
```bash
# WhatWeb — aggressive web fingerprinting
sudo apt-get install -y whatweb

# httpx for header extraction
go install github.com/projectdiscovery/httpx/cmd/httpx@latest

# Wappalyzer CLI (Node.js based)
npm install -g wappalyzer

# Additional tools
sudo apt-get install -y curl jq

# CMSeeK — CMS detection and enumeration
git clone https://github.com/Tuhinshubhra/CMSeeK.git /opt/CMSeeK 2>/dev/null
pip install -r /opt/CMSeeK/requirements.txt --break-system-packages 2>/dev/null

mkdir -p /workspace/output
```

## Phase 1: HTTP Header Analysis
```bash
TARGET=TARGET

echo "[*] Analyzing HTTP response headers for $TARGET"

# Capture full headers from both HTTP and HTTPS
curl -sI "http://${TARGET}/" 2>/dev/null | tee /workspace/output/${TARGET}_headers_http.txt
curl -sI "https://${TARGET}/" 2>/dev/null | tee /workspace/output/${TARGET}_headers_https.txt

# Extract technology indicators
echo "=== Technology Indicators from Headers ===" > /workspace/output/${TARGET}_header_tech.txt

for PROTO in http https; do
  echo "--- ${PROTO}://${TARGET} ---" >> /workspace/output/${TARGET}_header_tech.txt
  HEADER_FILE="/workspace/output/${TARGET}_headers_${PROTO}.txt"

  # Server header
  grep -i "^Server:" "$HEADER_FILE" >> /workspace/output/${TARGET}_header_tech.txt

  # Language/framework indicators
  grep -i "^X-Powered-By:" "$HEADER_FILE" >> /workspace/output/${TARGET}_header_tech.txt
  grep -i "^X-AspNet-Version:" "$HEADER_FILE" >> /workspace/output/${TARGET}_header_tech.txt
  grep -i "^X-AspNetMvc-Version:" "$HEADER_FILE" >> /workspace/output/${TARGET}_header_tech.txt
  grep -i "^X-Runtime:" "$HEADER_FILE" >> /workspace/output/${TARGET}_header_tech.txt
  grep -i "^X-Generator:" "$HEADER_FILE" >> /workspace/output/${TARGET}_header_tech.txt

  # Cookie technology fingerprints
  grep -i "^Set-Cookie:" "$HEADER_FILE" >> /workspace/output/${TARGET}_header_tech.txt

  # Security headers (reveals proxy / WAF / platform)
  grep -iE "^(X-Frame-Options|Content-Security-Policy|Strict-Transport-Security|X-Content-Type-Options|X-XSS-Protection):" \
    "$HEADER_FILE" >> /workspace/output/${TARGET}_header_tech.txt
done

# Decode cookie technologies
echo "=== Cookie Technology Mapping ===" >> /workspace/output/${TARGET}_header_tech.txt
COOKIES=$(grep -i "set-cookie" /workspace/output/${TARGET}_headers_https.txt)
echo "$COOKIES" | grep -qi "PHPSESSID" && echo "  [+] PHP detected (PHPSESSID)" >> /workspace/output/${TARGET}_header_tech.txt
echo "$COOKIES" | grep -qi "JSESSIONID" && echo "  [+] Java/J2EE detected (JSESSIONID)" >> /workspace/output/${TARGET}_header_tech.txt
echo "$COOKIES" | grep -qi "ASP.NET" && echo "  [+] ASP.NET detected (ASP.NET_SessionId)" >> /workspace/output/${TARGET}_header_tech.txt
echo "$COOKIES" | grep -qi "connect.sid" && echo "  [+] Node.js/Express detected (connect.sid)" >> /workspace/output/${TARGET}_header_tech.txt
echo "$COOKIES" | grep -qi "laravel_session" && echo "  [+] Laravel detected (laravel_session)" >> /workspace/output/${TARGET}_header_tech.txt
echo "$COOKIES" | grep -qi "django" && echo "  [+] Django detected (csrftoken/django)" >> /workspace/output/${TARGET}_header_tech.txt
echo "$COOKIES" | grep -qi "_rails" && echo "  [+] Ruby on Rails detected (_rails session)" >> /workspace/output/${TARGET}_header_tech.txt

cat /workspace/output/${TARGET}_header_tech.txt
```

## Phase 2: WhatWeb Aggressive Scan
```bash
TARGET=TARGET

echo "[*] Running WhatWeb aggressive scan"

# Aggression levels: 1=stealthy, 3=aggressive, 4=heavy
whatweb -a 3 "https://${TARGET}" --log-json=/workspace/output/${TARGET}_whatweb.json \
  | tee /workspace/output/${TARGET}_whatweb.txt

# Parse key findings from JSON
echo "=== WhatWeb Findings ===" > /workspace/output/${TARGET}_whatweb_summary.txt
cat /workspace/output/${TARGET}_whatweb.json \
  | jq -r '.[].plugins | to_entries[] | "\(.key): \(.value.string // .value.version // "detected")"' \
  2>/dev/null | sort -u \
  | tee -a /workspace/output/${TARGET}_whatweb_summary.txt

# Scan additional paths for different technologies
for PATH in / /wp-admin/ /administrator/ /admin/ /user/login /api /graphql; do
  echo "--- Scanning https://${TARGET}${PATH} ---"
  whatweb -a 1 "https://${TARGET}${PATH}" 2>/dev/null
done | tee -a /workspace/output/${TARGET}_whatweb_paths.txt
```

## Phase 3: JavaScript Framework and Library Detection
```bash
TARGET=TARGET

echo "[*] Detecting JavaScript frameworks and libraries"

# Download the page source
curl -sL "https://${TARGET}/" > /workspace/output/${TARGET}_page_source.html

# Search for common framework signatures in HTML/JS
echo "=== JavaScript Framework Detection ===" > /workspace/output/${TARGET}_js_frameworks.txt

PAGE="/workspace/output/${TARGET}_page_source.html"

grep -qi "react" "$PAGE" && echo "[+] React.js detected" >> /workspace/output/${TARGET}_js_frameworks.txt
grep -qi "__next" "$PAGE" && echo "[+] Next.js detected" >> /workspace/output/${TARGET}_js_frameworks.txt
grep -qi "ng-version\|ng-app\|angular" "$PAGE" && echo "[+] Angular detected" >> /workspace/output/${TARGET}_js_frameworks.txt
grep -qi "vue\|__vue__\|v-app" "$PAGE" && echo "[+] Vue.js detected" >> /workspace/output/${TARGET}_js_frameworks.txt
grep -qi "nuxt\|__nuxt" "$PAGE" && echo "[+] Nuxt.js detected" >> /workspace/output/${TARGET}_js_frameworks.txt
grep -qi "svelte" "$PAGE" && echo "[+] Svelte detected" >> /workspace/output/${TARGET}_js_frameworks.txt
grep -qi "jquery\|jQuery" "$PAGE" && echo "[+] jQuery detected" >> /workspace/output/${TARGET}_js_frameworks.txt
grep -qi "bootstrap" "$PAGE" && echo "[+] Bootstrap detected" >> /workspace/output/${TARGET}_js_frameworks.txt
grep -qi "tailwindcss\|tailwind" "$PAGE" && echo "[+] Tailwind CSS detected" >> /workspace/output/${TARGET}_js_frameworks.txt
grep -qi "webpack\|webpackJsonp" "$PAGE" && echo "[+] Webpack detected" >> /workspace/output/${TARGET}_js_frameworks.txt
grep -qi "gatsby" "$PAGE" && echo "[+] Gatsby detected" >> /workspace/output/${TARGET}_js_frameworks.txt

# Extract all script sources
grep -oP 'src="[^"]*\.js[^"]*"' "$PAGE" \
  | sed 's/src="//;s/"//' \
  | sort -u \
  | tee /workspace/output/${TARGET}_js_sources.txt

echo "[*] External JS files: $(wc -l < /workspace/output/${TARGET}_js_sources.txt)"

# Detect versions from JS filenames
grep -oP '[-/](v?\d+\.\d+[\.\d]*)' /workspace/output/${TARGET}_js_sources.txt \
  | sort -u | tee /workspace/output/${TARGET}_js_versions.txt

cat /workspace/output/${TARGET}_js_frameworks.txt
```

## Phase 4: CMS Detection and Version Enumeration
```bash
TARGET=TARGET

echo "[*] Detecting and enumerating CMS"

# WordPress detection
echo "=== WordPress Check ===" > /workspace/output/${TARGET}_cms.txt
WP_CHECK=$(curl -sL "https://${TARGET}/wp-login.php" -o /dev/null -w "%{http_code}" 2>/dev/null)
if [ "$WP_CHECK" = "200" ]; then
  echo "[+] WordPress detected (wp-login.php accessible)" >> /workspace/output/${TARGET}_cms.txt

  # Version from meta generator
  curl -sL "https://${TARGET}/" | grep -oP 'content="WordPress \K[^"]+' \
    >> /workspace/output/${TARGET}_cms.txt

  # Version from readme
  curl -s "https://${TARGET}/readme.html" | grep -i "version" | head -3 \
    >> /workspace/output/${TARGET}_cms.txt

  # Enumerate plugins via known paths
  for plugin in akismet jetpack contact-form-7 yoast-seo woocommerce; do
    STATUS=$(curl -s -o /dev/null -w "%{http_code}" "https://${TARGET}/wp-content/plugins/${plugin}/readme.txt")
    [ "$STATUS" = "200" ] && echo "[+] WP Plugin: $plugin" >> /workspace/output/${TARGET}_cms.txt
  done

  # Enumerate themes
  curl -sL "https://${TARGET}/" | grep -oP 'wp-content/themes/\K[^/]+' | sort -u \
    >> /workspace/output/${TARGET}_cms.txt
fi

# Joomla detection
JOOMLA_CHECK=$(curl -s "https://${TARGET}/administrator/" -o /dev/null -w "%{http_code}" 2>/dev/null)
if [ "$JOOMLA_CHECK" = "200" ]; then
  echo "[+] Joomla detected (administrator/ accessible)" >> /workspace/output/${TARGET}_cms.txt
  curl -s "https://${TARGET}/administrator/manifests/files/joomla.xml" \
    | grep -oP '<version>\K[^<]+' >> /workspace/output/${TARGET}_cms.txt
fi

# Drupal detection
DRUPAL_CHECK=$(curl -s "https://${TARGET}/core/CHANGELOG.txt" -o /dev/null -w "%{http_code}" 2>/dev/null)
if [ "$DRUPAL_CHECK" = "200" ]; then
  echo "[+] Drupal detected" >> /workspace/output/${TARGET}_cms.txt
  curl -s "https://${TARGET}/core/CHANGELOG.txt" | head -5 >> /workspace/output/${TARGET}_cms.txt
fi

# CMSeeK automated scan
python3 /opt/CMSeeK/cmseek.py -u "https://${TARGET}" --batch 2>/dev/null \
  | tee -a /workspace/output/${TARGET}_cms.txt

cat /workspace/output/${TARGET}_cms.txt
```

## Phase 5: Comprehensive httpx Technology Detection
```bash
TARGET=TARGET

echo "[*] Running httpx technology detection"

echo "https://${TARGET}" | httpx -silent \
  -status-code \
  -title \
  -tech-detect \
  -server \
  -content-type \
  -cdn \
  -json \
  | tee /workspace/output/${TARGET}_httpx_tech.json

# Human-readable output
cat /workspace/output/${TARGET}_httpx_tech.json \
  | jq -r '"URL: \(.url)\nStatus: \(.status_code)\nTitle: \(.title)\nServer: \(.webserver)\nTech: \(.tech | join(", "))\nCDN: \(.cdn_name // "none")"' \
  | tee /workspace/output/${TARGET}_httpx_tech_summary.txt

# If subdomains file exists, scan all
if [ -f /workspace/output/${TARGET}_subdomains_all.txt ]; then
  echo "[*] Scanning all subdomains for technology"
  cat /workspace/output/${TARGET}_subdomains_all.txt \
    | httpx -silent -tech-detect -json \
    | tee /workspace/output/${TARGET}_all_subs_tech.json

  # Unique technologies across all subdomains
  cat /workspace/output/${TARGET}_all_subs_tech.json \
    | jq -r '.tech[]?' | sort | uniq -c | sort -rn \
    | tee /workspace/output/${TARGET}_tech_frequency.txt
fi
```

## Phase 6: Compile Technology Profile
```bash
TARGET=TARGET

echo "[*] Compiling comprehensive technology profile"

cat <<PROFILE > /workspace/output/${TARGET}_tech_profile.txt
=== Technology Profile: $TARGET ===
Generated: $(date -u +"%Y-%m-%d %H:%M UTC")

--- Web Server ---
$(grep -i "^Server:" /workspace/output/${TARGET}_headers_https.txt)

--- Language / Framework ---
$(grep -i "X-Powered-By\|X-Runtime\|X-Generator" /workspace/output/${TARGET}_header_tech.txt)
$(grep "detected" /workspace/output/${TARGET}_header_tech.txt | grep -i "PHP\|Java\|ASP\|Node\|Laravel\|Django\|Rails")

--- CMS ---
$(cat /workspace/output/${TARGET}_cms.txt 2>/dev/null | head -10)

--- JavaScript Stack ---
$(cat /workspace/output/${TARGET}_js_frameworks.txt)

--- WhatWeb Results ---
$(cat /workspace/output/${TARGET}_whatweb_summary.txt 2>/dev/null | head -20)

--- httpx Detection ---
$(cat /workspace/output/${TARGET}_httpx_tech_summary.txt 2>/dev/null)
PROFILE

cat /workspace/output/${TARGET}_tech_profile.txt
```

## Report Template
```
Target: TARGET
Date: $(date -u +"%Y-%m-%d %H:%M UTC")
Technique: Web Technology Stack Profiling

=== Server Infrastructure ===
Web Server:       ___
Reverse Proxy:    ___
CDN:              ___

=== Backend Stack ===
Language:         ___
Framework:        ___
CMS:              ___ (version: ___)

=== Frontend Stack ===
JS Framework:     ___
CSS Framework:    ___
Build Tool:       ___

=== Notable Libraries ===
[List detected libraries with versions]

=== Security-Relevant Findings ===
- [Outdated component versions with known CVEs]
- [Default CMS configurations]
- [Exposed debug/admin interfaces]
- [Information disclosure via headers]

=== Recommendations ===
- Remove version information from Server and X-Powered-By headers
- Update outdated components to latest stable versions
- Disable debug modes in production
- Implement security headers (CSP, HSTS, X-Frame-Options)

=== Output Files ===
- /workspace/output/TARGET_header_tech.txt
- /workspace/output/TARGET_whatweb.json
- /workspace/output/TARGET_js_frameworks.txt
- /workspace/output/TARGET_cms.txt
- /workspace/output/TARGET_httpx_tech.json
- /workspace/output/TARGET_tech_profile.txt
```
