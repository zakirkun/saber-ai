# Email and Phone OSINT Gathering

## Overview
Email and phone OSINT gathers intelligence about an organization's personnel by discovering email addresses, validating their existence, identifying email patterns, and correlating identities across social media and breach databases. This intelligence feeds into social engineering, credential stuffing, and targeted phishing campaigns. The methodology combines passive data collection from public sources with active validation techniques such as SMTP probing and API queries, while maintaining operational security.

## Prerequisites
```bash
# Core utilities
sudo apt-get install -y curl jq whois swaks

# theHarvester — email and subdomain harvester
pip install theHarvester --break-system-packages

# h8mail — email breach lookup
pip install h8mail --break-system-packages

# emailfinder
pip install emailfinder --break-system-packages 2>/dev/null

# httpx for web probing
go install github.com/projectdiscovery/httpx/cmd/httpx@latest

# Additional OSINT tools
pip install holehe --break-system-packages 2>/dev/null

mkdir -p /workspace/output
```

## Phase 1: Email Pattern Detection and Harvesting
```bash
TARGET=TARGET

echo "[*] Harvesting emails for $TARGET"

# theHarvester — multi-source email collection
theHarvester -d $TARGET -b all -l 500 -f /workspace/output/${TARGET}_harvester \
  2>/dev/null | tee /workspace/output/${TARGET}_harvester_stdout.txt

# Extract just the email addresses
grep -oP '[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}' \
  /workspace/output/${TARGET}_harvester_stdout.txt \
  | sort -u | tee /workspace/output/${TARGET}_emails_raw.txt

echo "[*] Raw emails found: $(wc -l < /workspace/output/${TARGET}_emails_raw.txt)"

# Detect naming pattern
echo "=== Email Pattern Analysis ===" > /workspace/output/${TARGET}_email_patterns.txt

# Count pattern types
FIRST_DOT_LAST=$(grep -cP '^[a-z]+\.[a-z]+@' /workspace/output/${TARGET}_emails_raw.txt)
FIRST_LAST=$(grep -cP '^[a-z]+[a-z]+@' /workspace/output/${TARGET}_emails_raw.txt)
FLAST=$(grep -cP '^[a-z][a-z]+@' /workspace/output/${TARGET}_emails_raw.txt)
FIRSTL=$(grep -cP '^[a-z]+[a-z]@' /workspace/output/${TARGET}_emails_raw.txt)

echo "first.last@: $FIRST_DOT_LAST" >> /workspace/output/${TARGET}_email_patterns.txt
echo "firstlast@:  $FIRST_LAST" >> /workspace/output/${TARGET}_email_patterns.txt
echo "flast@:      $FLAST" >> /workspace/output/${TARGET}_email_patterns.txt
echo "firstl@:     $FIRSTL" >> /workspace/output/${TARGET}_email_patterns.txt

# Determine dominant pattern
echo "[*] Detected patterns:"
cat /workspace/output/${TARGET}_email_patterns.txt

# Search via Google / public sources
curl -s "https://www.google.com/search?q=%22@${TARGET}%22+email" \
  -H "User-Agent: Mozilla/5.0" 2>/dev/null \
  | grep -oP '[a-zA-Z0-9._%+-]+@'"${TARGET}" \
  | sort -u >> /workspace/output/${TARGET}_emails_raw.txt

sort -u -o /workspace/output/${TARGET}_emails_raw.txt /workspace/output/${TARGET}_emails_raw.txt
```

## Phase 2: Email Validation via SMTP
```bash
TARGET=TARGET

echo "[*] Validating email addresses via SMTP"

# Determine MX server
MX_SERVER=$(dig +short $TARGET MX | sort -n | head -1 | awk '{print $2}' | sed 's/\.$//')
echo "[*] Primary MX: $MX_SERVER"

# SMTP VRFY technique
echo "=== SMTP Validation ===" > /workspace/output/${TARGET}_email_validation.txt

while IFS= read -r email; do
  echo "[*] Testing: $email"

  # VRFY method
  VRFY_RESULT=$(swaks --to "$email" --server "$MX_SERVER" --quit-after RCPT --hide-all \
    --timeout 10 2>&1)

  if echo "$VRFY_RESULT" | grep -q "250"; then
    echo "VALID:   $email" >> /workspace/output/${TARGET}_email_validation.txt
  elif echo "$VRFY_RESULT" | grep -q "550"; then
    echo "INVALID: $email" >> /workspace/output/${TARGET}_email_validation.txt
  elif echo "$VRFY_RESULT" | grep -q "252"; then
    echo "UNKNOWN: $email (catch-all possible)" >> /workspace/output/${TARGET}_email_validation.txt
  else
    echo "ERROR:   $email (connection issue or rate limited)" >> /workspace/output/${TARGET}_email_validation.txt
  fi

  sleep 2
done < /workspace/output/${TARGET}_emails_raw.txt

# Summary
echo "=== Validation Summary ==="
echo "Valid:   $(grep -c '^VALID' /workspace/output/${TARGET}_email_validation.txt)"
echo "Invalid: $(grep -c '^INVALID' /workspace/output/${TARGET}_email_validation.txt)"
echo "Unknown: $(grep -c '^UNKNOWN' /workspace/output/${TARGET}_email_validation.txt)"

# Extract valid emails
grep '^VALID' /workspace/output/${TARGET}_email_validation.txt \
  | awk '{print $2}' > /workspace/output/${TARGET}_emails_valid.txt

# Catch-all detection
RANDOM_ADDR="nonexistent_test_$(head /dev/urandom | tr -dc a-z | head -c 10)@${TARGET}"
CATCHALL=$(swaks --to "$RANDOM_ADDR" --server "$MX_SERVER" --quit-after RCPT --hide-all \
  --timeout 10 2>&1)
if echo "$CATCHALL" | grep -q "250"; then
  echo "[!] CATCH-ALL DETECTED: $TARGET accepts all addresses"
  echo "CATCH-ALL: YES" >> /workspace/output/${TARGET}_email_validation.txt
else
  echo "[-] No catch-all detected"
  echo "CATCH-ALL: NO" >> /workspace/output/${TARGET}_email_validation.txt
fi
```

## Phase 3: Breach Database Lookup
```bash
TARGET=TARGET

echo "[*] Checking breach databases for $TARGET emails"

# h8mail — breach lookup (requires API keys for full results)
h8mail -t /workspace/output/${TARGET}_emails_valid.txt \
  --loose \
  -o /workspace/output/${TARGET}_h8mail_results.txt \
  2>/dev/null

# Parse h8mail output
cat /workspace/output/${TARGET}_h8mail_results.txt \
  | tee /workspace/output/${TARGET}_breach_results.txt

# Check Have I Been Pwned API (v3 — requires API key)
# export HIBP_API_KEY="your_key_here"
echo "=== HIBP Breach Check ===" > /workspace/output/${TARGET}_hibp.txt

while IFS= read -r email; do
  if [ -n "$HIBP_API_KEY" ]; then
    RESPONSE=$(curl -s "https://haveibeenpwned.com/api/v3/breachedaccount/${email}" \
      -H "hibp-api-key: ${HIBP_API_KEY}" \
      -H "User-Agent: OSINT-Recon" 2>/dev/null)

    if echo "$RESPONSE" | jq -e '.' >/dev/null 2>&1; then
      BREACHES=$(echo "$RESPONSE" | jq -r '.[].Name' | tr '\n' ', ')
      echo "BREACHED: $email | $BREACHES" >> /workspace/output/${TARGET}_hibp.txt
    else
      echo "CLEAN: $email" >> /workspace/output/${TARGET}_hibp.txt
    fi
    sleep 2
  else
    echo "SKIP: $email (no HIBP API key)" >> /workspace/output/${TARGET}_hibp.txt
  fi
done < /workspace/output/${TARGET}_emails_valid.txt

# Dehashed API check (if credentials available)
# curl -s "https://api.dehashed.com/search?query=domain:${TARGET}" \
#   -u "email:api_key" -H "Accept: application/json" \
#   | jq '.' > /workspace/output/${TARGET}_dehashed.txt

echo "[*] Breach lookup complete"
cat /workspace/output/${TARGET}_hibp.txt
```

## Phase 4: Social Media Correlation
```bash
TARGET=TARGET

echo "[*] Correlating emails with social media profiles"

# holehe — check email registration across services
echo "=== Social Media Correlation ===" > /workspace/output/${TARGET}_social.txt

while IFS= read -r email; do
  echo "[*] Checking social presence for: $email"

  holehe "$email" --no-color 2>/dev/null \
    | grep -E "\[x\]|\[+\]" \
    | tee -a /workspace/output/${TARGET}_social.txt

  echo "---" >> /workspace/output/${TARGET}_social.txt
  sleep 3
done < <(head -20 /workspace/output/${TARGET}_emails_valid.txt)

# LinkedIn employee enumeration via search engine
echo "=== LinkedIn Intelligence ===" >> /workspace/output/${TARGET}_social.txt
curl -s "https://www.google.com/search?q=site:linkedin.com/in+%22${TARGET}%22" \
  -H "User-Agent: Mozilla/5.0" 2>/dev/null \
  | grep -oP 'linkedin\.com/in/[a-zA-Z0-9-]+' \
  | sort -u | head -50 \
  | tee -a /workspace/output/${TARGET}_social.txt

# Extract employee names from LinkedIn profiles
grep 'linkedin.com/in/' /workspace/output/${TARGET}_social.txt \
  | sed 's|linkedin.com/in/||' | tr '-' ' ' \
  | tee /workspace/output/${TARGET}_employee_names.txt

echo "[*] Employee profiles found: $(wc -l < /workspace/output/${TARGET}_employee_names.txt)"

# Generate email candidates from names using detected pattern
PATTERN="first.last"  # Adjust based on Phase 1 findings
while IFS= read -r name; do
  FIRST=$(echo "$name" | awk '{print tolower($1)}')
  LAST=$(echo "$name" | awk '{print tolower($NF)}')
  [ -z "$FIRST" ] || [ -z "$LAST" ] && continue

  echo "${FIRST}.${LAST}@${TARGET}"
  echo "${FIRST}${LAST}@${TARGET}"
  echo "${FIRST:0:1}${LAST}@${TARGET}"
done < /workspace/output/${TARGET}_employee_names.txt \
  | sort -u | tee /workspace/output/${TARGET}_email_candidates.txt
```

## Phase 5: Phone Number OSINT
```bash
TARGET=TARGET

echo "[*] Phone number OSINT collection"

# Extract phone numbers from website
echo "=== Phone Numbers ===" > /workspace/output/${TARGET}_phones.txt

# Crawl target for phone number patterns
curl -sL "https://${TARGET}/" 2>/dev/null \
  | grep -oP '(\+?\d{1,3}[-.\s]?)?\(?\d{1,4}\)?[-.\s]?\d{1,4}[-.\s]?\d{1,9}' \
  | sort -u | tee -a /workspace/output/${TARGET}_phones.txt

# Also check contact, about, and privacy pages
for page in contact about team privacy impressum imprint; do
  curl -sL "https://${TARGET}/${page}" 2>/dev/null \
    | grep -oP '(\+?\d{1,3}[-.\s]?)?\(?\d{1,4}\)?[-.\s]?\d{1,4}[-.\s]?\d{1,9}' \
    | sort -u
done >> /workspace/output/${TARGET}_phones.txt

sort -u -o /workspace/output/${TARGET}_phones.txt /workspace/output/${TARGET}_phones.txt

# WHOIS phone data
whois $TARGET 2>/dev/null \
  | grep -iE "(phone|tel|fax):" \
  | tee -a /workspace/output/${TARGET}_phones.txt

echo "[*] Phone numbers collected: $(wc -l < /workspace/output/${TARGET}_phones.txt)"

# NumVerify API validation (free tier: 100 lookups/month)
# export NUMVERIFY_KEY="your_api_key"
if [ -n "$NUMVERIFY_KEY" ]; then
  echo "=== Phone Validation ===" >> /workspace/output/${TARGET}_phones.txt
  while IFS= read -r phone; do
    CLEAN=$(echo "$phone" | tr -dc '0-9+')
    curl -s "http://apilayer.net/api/validate?access_key=${NUMVERIFY_KEY}&number=${CLEAN}" \
      | jq -r '"Number: \(.number) | Valid: \(.valid) | Carrier: \(.carrier) | Type: \(.line_type) | Location: \(.location)"' \
      >> /workspace/output/${TARGET}_phone_validation.txt
    sleep 1
  done < /workspace/output/${TARGET}_phones.txt
fi
```

## Phase 6: Compile Personnel Intelligence Report
```bash
TARGET=TARGET

echo "[*] Compiling personnel intelligence"

cat <<INTEL > /workspace/output/${TARGET}_personnel_intel.txt
=== Personnel Intelligence Report: $TARGET ===
Generated: $(date -u +"%Y-%m-%d %H:%M UTC")

--- Email Statistics ---
Total Emails Found:    $(wc -l < /workspace/output/${TARGET}_emails_raw.txt)
Validated (SMTP):      $(grep -c '^VALID' /workspace/output/${TARGET}_email_validation.txt 2>/dev/null || echo 0)
Breached Accounts:     $(grep -c '^BREACHED' /workspace/output/${TARGET}_hibp.txt 2>/dev/null || echo 0)
Catch-All Domain:      $(grep 'CATCH-ALL' /workspace/output/${TARGET}_email_validation.txt | awk '{print $2}')

--- Email Pattern ---
$(cat /workspace/output/${TARGET}_email_patterns.txt)

--- Validated Emails ---
$(cat /workspace/output/${TARGET}_emails_valid.txt 2>/dev/null)

--- Employee Names (from LinkedIn) ---
$(cat /workspace/output/${TARGET}_employee_names.txt 2>/dev/null | head -20)

--- Phone Numbers ---
$(cat /workspace/output/${TARGET}_phones.txt 2>/dev/null)

--- Social Media Presence ---
$(grep -E "\[x\]|\[+\]" /workspace/output/${TARGET}_social.txt 2>/dev/null | head -20)
INTEL

cat /workspace/output/${TARGET}_personnel_intel.txt
```

## Report Template
```
Target: TARGET
Date: $(date -u +"%Y-%m-%d %H:%M UTC")
Technique: Email and Phone OSINT Gathering

=== Email Intelligence ===
Total Emails Harvested:     ___
Naming Pattern:             [first.last / flast / firstl / other]
SMTP Validated:             ___
Catch-All Domain:           [YES / NO]

=== Breach Exposure ===
Emails in Breaches:         ___
Notable Breaches:           [List breach names]
Credentials at Risk:        ___

=== Social Media ===
LinkedIn Profiles:          ___
Social Accounts Correlated: ___

=== Phone Intelligence ===
Phone Numbers Found:        ___
Validated Numbers:          ___

=== Generated Email Candidates ===
Candidate Addresses:        ___
[Useful for password spraying / phishing]

=== Recommendations ===
- Implement DMARC with reject policy
- Monitor for credential exposure via breach notification services
- Train employees on phishing awareness
- Restrict SMTP VRFY and EXPN commands
- Minimize phone number exposure on public pages

=== Output Files ===
- /workspace/output/TARGET_emails_raw.txt
- /workspace/output/TARGET_emails_valid.txt
- /workspace/output/TARGET_email_patterns.txt
- /workspace/output/TARGET_hibp.txt
- /workspace/output/TARGET_social.txt
- /workspace/output/TARGET_phones.txt
- /workspace/output/TARGET_personnel_intel.txt
```
