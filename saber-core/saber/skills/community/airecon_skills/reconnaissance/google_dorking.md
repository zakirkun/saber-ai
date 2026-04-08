# Advanced Google Dorking for OSINT

## Overview
Google dorking leverages advanced search operators to uncover sensitive data, exposed files, login panels, and misconfigurations indexed by search engines. By combining operators like `site:`, `inurl:`, `intitle:`, `filetype:`, and `ext:`, an attacker or penetration tester can rapidly discover attack surface that would otherwise require hours of manual browsing. This technique is a cornerstone of passive reconnaissance because it generates zero direct traffic to the target.

## Prerequisites
```bash
# Core utilities
sudo apt-get install -y curl jq

# SearXNG (self-hosted meta-search engine for automated dorking)
# Deploy via Docker or use a public instance
docker pull searxng/searxng
docker run -d -p 8888:8080 --name searxng searxng/searxng

# Optional: Google Custom Search API key (100 free queries/day)
# export GOOGLE_API_KEY="YOUR_API_KEY"
# export GOOGLE_CX="YOUR_CUSTOM_SEARCH_ENGINE_ID"

# Output directory
mkdir -p /workspace/output
```

## Phase 1: Construct Targeted Dorks
```bash
TARGET=TARGET

# --- Login & Admin Panel Discovery ---
# 1. Find login pages
echo "site:$TARGET inurl:login" >> /workspace/output/${TARGET}_dorks.txt
# 2. Admin panels
echo "site:$TARGET inurl:admin" >> /workspace/output/${TARGET}_dorks.txt
# 3. Dashboard interfaces
echo "site:$TARGET intitle:\"dashboard\" inurl:admin" >> /workspace/output/${TARGET}_dorks.txt
# 4. CPanel / WHM
echo "site:$TARGET inurl:cpanel OR inurl:whm" >> /workspace/output/${TARGET}_dorks.txt

# --- Exposed Files & Directories ---
# 5. Directory listings
echo "site:$TARGET intitle:\"Index of /\"" >> /workspace/output/${TARGET}_dorks.txt
# 6. Configuration files
echo "site:$TARGET filetype:conf OR filetype:cfg OR filetype:ini" >> /workspace/output/${TARGET}_dorks.txt
# 7. SQL database dumps
echo "site:$TARGET filetype:sql \"INSERT INTO\" OR \"CREATE TABLE\"" >> /workspace/output/${TARGET}_dorks.txt
# 8. Environment files
echo "site:$TARGET filetype:env \"DB_PASSWORD\" OR \"API_KEY\"" >> /workspace/output/${TARGET}_dorks.txt
# 9. Backup archives
echo "site:$TARGET filetype:bak OR filetype:old OR filetype:backup" >> /workspace/output/${TARGET}_dorks.txt
# 10. Log files
echo "site:$TARGET filetype:log" >> /workspace/output/${TARGET}_dorks.txt

# --- Sensitive Documents ---
# 11. PDF reports with internal info
echo "site:$TARGET filetype:pdf \"confidential\" OR \"internal use only\"" >> /workspace/output/${TARGET}_dorks.txt
# 12. Excel spreadsheets
echo "site:$TARGET filetype:xlsx OR filetype:csv \"password\" OR \"username\"" >> /workspace/output/${TARGET}_dorks.txt
# 13. Word documents with metadata
echo "site:$TARGET filetype:docx \"draft\" OR \"restricted\"" >> /workspace/output/${TARGET}_dorks.txt

# --- Infrastructure Leaks ---
# 14. Git exposed
echo "site:$TARGET inurl:\".git\"" >> /workspace/output/${TARGET}_dorks.txt
# 15. Swagger / API docs
echo "site:$TARGET inurl:swagger OR inurl:api-docs" >> /workspace/output/${TARGET}_dorks.txt
# 16. phpinfo exposure
echo "site:$TARGET ext:php intitle:phpinfo" >> /workspace/output/${TARGET}_dorks.txt
# 17. WordPress config
echo "site:$TARGET inurl:wp-config.php filetype:php" >> /workspace/output/${TARGET}_dorks.txt
# 18. Error messages with stack traces
echo "site:$TARGET \"Fatal error\" OR \"Stack trace\" OR \"Traceback\"" >> /workspace/output/${TARGET}_dorks.txt

# --- Credential & Secret Leaks ---
# 19. Exposed .htpasswd
echo "site:$TARGET filetype:htpasswd" >> /workspace/output/${TARGET}_dorks.txt
# 20. SSH private keys
echo "site:$TARGET filetype:pem OR filetype:key \"PRIVATE KEY\"" >> /workspace/output/${TARGET}_dorks.txt
# 21. AWS credentials
echo "site:$TARGET \"AKIA\" filetype:txt OR filetype:cfg" >> /workspace/output/${TARGET}_dorks.txt
# 22. Passwords in URLs
echo "site:$TARGET inurl:password OR inurl:passwd" >> /workspace/output/${TARGET}_dorks.txt
# 23. OAuth tokens
echo "site:$TARGET \"access_token\" OR \"client_secret\"" >> /workspace/output/${TARGET}_dorks.txt

cat /workspace/output/${TARGET}_dorks.txt
echo "[*] Generated $(wc -l < /workspace/output/${TARGET}_dorks.txt) dorks"
```

## Phase 2: Automated Querying via SearXNG API
```bash
TARGET=TARGET
SEARXNG_URL="http://localhost:8888"

while IFS= read -r dork; do
  echo "[*] Querying: $dork"

  ENCODED=$(python3 -c "import urllib.parse; print(urllib.parse.quote('$dork'))")

  curl -s "${SEARXNG_URL}/search?q=${ENCODED}&format=json&engines=google,bing,duckduckgo" \
    | jq -r '.results[] | "\(.url) | \(.title)"' \
    >> /workspace/output/${TARGET}_dorking_results_raw.txt

  sleep 3
done < /workspace/output/${TARGET}_dorks.txt

sort -u /workspace/output/${TARGET}_dorking_results_raw.txt \
  > /workspace/output/${TARGET}_dorking_results.txt

echo "[*] Total unique results: $(wc -l < /workspace/output/${TARGET}_dorking_results.txt)"
```

## Phase 3: Google Custom Search API (Alternative)
```bash
TARGET=TARGET

# Requires GOOGLE_API_KEY and GOOGLE_CX environment variables
DORK="site:${TARGET} inurl:admin"
ENCODED=$(python3 -c "import urllib.parse; print(urllib.parse.quote('${DORK}'))")

curl -s "https://www.googleapis.com/customsearch/v1?key=${GOOGLE_API_KEY}&cx=${GOOGLE_CX}&q=${ENCODED}" \
  | jq -r '.items[] | "\(.link) | \(.title)"' \
  | tee /workspace/output/${TARGET}_google_api_results.txt

# Paginate through results (10 per page, up to 100)
for START in 11 21 31 41 51 61 71 81 91; do
  curl -s "https://www.googleapis.com/customsearch/v1?key=${GOOGLE_API_KEY}&cx=${GOOGLE_CX}&q=${ENCODED}&start=${START}" \
    | jq -r '.items[]? | "\(.link) | \(.title)"' \
    >> /workspace/output/${TARGET}_google_api_results.txt
  sleep 1
done

echo "[*] Google API results: $(wc -l < /workspace/output/${TARGET}_google_api_results.txt)"
```

## Phase 4: Filter and Categorize Results
```bash
TARGET=TARGET
INPUT="/workspace/output/${TARGET}_dorking_results.txt"

# Extract unique URLs
awk -F' \\| ' '{print $1}' "$INPUT" | sort -u > /workspace/output/${TARGET}_dork_urls.txt

# Categorize by type
grep -iE "login|signin|auth" "$INPUT" > /workspace/output/${TARGET}_dork_logins.txt
grep -iE "admin|dashboard|manage" "$INPUT" > /workspace/output/${TARGET}_dork_admin.txt
grep -iE "\.sql|\.bak|\.log|\.env|\.conf" "$INPUT" > /workspace/output/${TARGET}_dork_files.txt
grep -iE "index of|directory listing" "$INPUT" > /workspace/output/${TARGET}_dork_dirlist.txt
grep -iE "swagger|api-doc|graphql" "$INPUT" > /workspace/output/${TARGET}_dork_api.txt
grep -iE "\.pdf|\.docx|\.xlsx" "$INPUT" > /workspace/output/${TARGET}_dork_documents.txt

echo "=== Dorking Categorization ==="
echo "Login pages:       $(wc -l < /workspace/output/${TARGET}_dork_logins.txt)"
echo "Admin panels:      $(wc -l < /workspace/output/${TARGET}_dork_admin.txt)"
echo "Exposed files:     $(wc -l < /workspace/output/${TARGET}_dork_files.txt)"
echo "Directory listings: $(wc -l < /workspace/output/${TARGET}_dork_dirlist.txt)"
echo "API endpoints:     $(wc -l < /workspace/output/${TARGET}_dork_api.txt)"
echo "Documents:         $(wc -l < /workspace/output/${TARGET}_dork_documents.txt)"
```

## Phase 5: Validate Live Targets with httpx
```bash
TARGET=TARGET

# Probe discovered URLs for live hosts
cat /workspace/output/${TARGET}_dork_urls.txt \
  | httpx -silent -status-code -title -content-length -tech-detect \
  | tee /workspace/output/${TARGET}_dork_live.txt

# Filter only 200 OK responses
grep "\[200\]" /workspace/output/${TARGET}_dork_live.txt \
  > /workspace/output/${TARGET}_dork_live_200.txt

echo "[*] Live targets with 200 OK: $(wc -l < /workspace/output/${TARGET}_dork_live_200.txt)"
```

## Phase 6: Screenshot Interesting Findings
```bash
TARGET=TARGET

# Use gowitness for screenshotting discovered pages
cat /workspace/output/${TARGET}_dork_live_200.txt \
  | awk '{print $1}' \
  | gowitness file -f - -P /workspace/output/${TARGET}_dork_screenshots/ --timeout 15

echo "[*] Screenshots saved to /workspace/output/${TARGET}_dork_screenshots/"
ls /workspace/output/${TARGET}_dork_screenshots/ | wc -l
```

## Report Template
```
Target: TARGET
Date: $(date -u +"%Y-%m-%d %H:%M UTC")
Technique: Google Dorking / OSINT

=== Summary ===
Total dorks executed:        ___
Total unique URLs discovered: ___
Live targets (200 OK):       ___

=== Categorized Findings ===
Login pages found:       ___
Admin panels found:      ___
Exposed files found:     ___
Directory listings found: ___
API documentation found: ___
Sensitive documents:     ___

=== Critical Findings ===
[List any exposed credentials, database dumps, .env files, private keys]

=== Recommendations ===
- Remove sensitive files from public web roots
- Add robots.txt directives for admin paths
- Implement authentication on exposed dashboards
- Review and restrict directory listing configurations
- Monitor Google Search Console for indexed sensitive pages

=== Output Files ===
- /workspace/output/TARGET_dorks.txt
- /workspace/output/TARGET_dorking_results.txt
- /workspace/output/TARGET_dork_logins.txt
- /workspace/output/TARGET_dork_admin.txt
- /workspace/output/TARGET_dork_files.txt
- /workspace/output/TARGET_dork_live_200.txt
- /workspace/output/TARGET_dork_screenshots/
```
