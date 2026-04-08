# TLS/SSL Certificate Intelligence

## Overview
TLS/SSL certificate analysis is a passive reconnaissance technique that extracts intelligence from public certificate data. Certificates contain Subject Alternative Names (SANs), Common Names (CNs), issuer details, and validity periods — all of which reveal hidden subdomains, internal hostnames, organizational structure, and infrastructure patterns. Certificate Transparency (CT) logs provide a historical record of every certificate ever issued for a domain, making this one of the richest passive data sources available.

## Prerequisites
```bash
# OpenSSL (usually pre-installed)
sudo apt-get install -y openssl

# tlsx — fast TLS data extraction from ProjectDiscovery
go install github.com/projectdiscovery/tlsx/cmd/tlsx@latest

# jq for JSON parsing
sudo apt-get install -y jq curl

# httpx for probing
go install github.com/projectdiscovery/httpx/cmd/httpx@latest

# subfinder for comparison
go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest

mkdir -p /workspace/output
```

## Phase 1: Extract Certificate Chain with OpenSSL
```bash
TARGET=TARGET

echo "[*] Extracting TLS certificate chain from $TARGET"

# Full certificate chain dump
echo | openssl s_client -connect ${TARGET}:443 -servername ${TARGET} \
  -showcerts 2>/dev/null | tee /workspace/output/${TARGET}_cert_chain.pem

# Extract leaf certificate details
echo | openssl s_client -connect ${TARGET}:443 -servername ${TARGET} 2>/dev/null \
  | openssl x509 -noout -text \
  | tee /workspace/output/${TARGET}_cert_details.txt

# Key fields extraction
echo "=== Subject ===" > /workspace/output/${TARGET}_cert_summary.txt
echo | openssl s_client -connect ${TARGET}:443 -servername ${TARGET} 2>/dev/null \
  | openssl x509 -noout -subject >> /workspace/output/${TARGET}_cert_summary.txt

echo "=== Issuer ===" >> /workspace/output/${TARGET}_cert_summary.txt
echo | openssl s_client -connect ${TARGET}:443 -servername ${TARGET} 2>/dev/null \
  | openssl x509 -noout -issuer >> /workspace/output/${TARGET}_cert_summary.txt

echo "=== Validity ===" >> /workspace/output/${TARGET}_cert_summary.txt
echo | openssl s_client -connect ${TARGET}:443 -servername ${TARGET} 2>/dev/null \
  | openssl x509 -noout -dates >> /workspace/output/${TARGET}_cert_summary.txt

echo "=== Serial ===" >> /workspace/output/${TARGET}_cert_summary.txt
echo | openssl s_client -connect ${TARGET}:443 -servername ${TARGET} 2>/dev/null \
  | openssl x509 -noout -serial >> /workspace/output/${TARGET}_cert_summary.txt

echo "=== Fingerprint (SHA-256) ===" >> /workspace/output/${TARGET}_cert_summary.txt
echo | openssl s_client -connect ${TARGET}:443 -servername ${TARGET} 2>/dev/null \
  | openssl x509 -noout -fingerprint -sha256 >> /workspace/output/${TARGET}_cert_summary.txt

cat /workspace/output/${TARGET}_cert_summary.txt
```

## Phase 2: Parse SANs and CNs for Subdomain Discovery
```bash
TARGET=TARGET

echo "[*] Extracting Subject Alternative Names"

# Extract SANs
echo | openssl s_client -connect ${TARGET}:443 -servername ${TARGET} 2>/dev/null \
  | openssl x509 -noout -ext subjectAltName \
  | grep -oP 'DNS:\K[^,\s]+' \
  | sort -u \
  | tee /workspace/output/${TARGET}_cert_sans.txt

# Extract CN
echo | openssl s_client -connect ${TARGET}:443 -servername ${TARGET} 2>/dev/null \
  | openssl x509 -noout -subject \
  | grep -oP 'CN\s*=\s*\K[^\s/]+' \
  >> /workspace/output/${TARGET}_cert_sans.txt

sort -u -o /workspace/output/${TARGET}_cert_sans.txt /workspace/output/${TARGET}_cert_sans.txt

echo "[*] Unique hostnames from certificate: $(wc -l < /workspace/output/${TARGET}_cert_sans.txt)"
cat /workspace/output/${TARGET}_cert_sans.txt

# Check for wildcard entries
grep '^\*\.' /workspace/output/${TARGET}_cert_sans.txt \
  | tee /workspace/output/${TARGET}_cert_wildcards.txt
echo "[*] Wildcard entries: $(wc -l < /workspace/output/${TARGET}_cert_wildcards.txt)"
```

## Phase 3: Certificate Transparency Log Mining via crt.sh
```bash
TARGET=TARGET

echo "[*] Querying Certificate Transparency logs via crt.sh"

# Query crt.sh API for all certificates
curl -s "https://crt.sh/?q=%25.${TARGET}&output=json" \
  | jq -r '.[].name_value' \
  | sed 's/\*\.//g' \
  | sort -u \
  | tee /workspace/output/${TARGET}_ct_subdomains.txt

echo "[*] CT log subdomains: $(wc -l < /workspace/output/${TARGET}_ct_subdomains.txt)"

# Get full certificate metadata
curl -s "https://crt.sh/?q=%25.${TARGET}&output=json" \
  | jq -r '.[] | "\(.id) | \(.issuer_name) | \(.not_before) | \(.not_after) | \(.name_value)"' \
  | tee /workspace/output/${TARGET}_ct_full.txt

# Identify unique issuers
curl -s "https://crt.sh/?q=%25.${TARGET}&output=json" \
  | jq -r '.[].issuer_name' \
  | sort | uniq -c | sort -rn \
  | tee /workspace/output/${TARGET}_ct_issuers.txt

echo "[*] Certificate issuers:"
cat /workspace/output/${TARGET}_ct_issuers.txt

# Recently issued certificates (potential new infrastructure)
curl -s "https://crt.sh/?q=%25.${TARGET}&output=json" \
  | jq -r '.[] | select(.not_before > "2024-01-01") | "\(.not_before) | \(.name_value)"' \
  | sort -u \
  | tee /workspace/output/${TARGET}_ct_recent.txt
```

## Phase 4: Bulk TLS Analysis with tlsx
```bash
TARGET=TARGET

echo "[*] Bulk TLS scanning with tlsx"

# Scan the main domain and known subdomains
cat /workspace/output/${TARGET}_ct_subdomains.txt \
  | tlsx -san -cn -so -silent \
  | tee /workspace/output/${TARGET}_tlsx_sans.txt

# Detailed TLS info including cipher suites, protocol versions
cat /workspace/output/${TARGET}_ct_subdomains.txt \
  | tlsx -silent -json \
    -tls-version \
    -cipher \
    -hash sha256 \
    -expired \
    -self-signed \
    -mismatched \
    -revoked \
  | tee /workspace/output/${TARGET}_tlsx_full.json

# Extract expired certificates
cat /workspace/output/${TARGET}_tlsx_full.json \
  | jq -r 'select(.expired == true) | .host' \
  | tee /workspace/output/${TARGET}_expired_certs.txt

# Extract self-signed certificates
cat /workspace/output/${TARGET}_tlsx_full.json \
  | jq -r 'select(.self_signed == true) | .host' \
  | tee /workspace/output/${TARGET}_selfsigned_certs.txt

# Extract weak TLS versions
cat /workspace/output/${TARGET}_tlsx_full.json \
  | jq -r 'select(.tls_version == "tls10" or .tls_version == "tls11") | "\(.host) | \(.tls_version)"' \
  | tee /workspace/output/${TARGET}_weak_tls.txt

echo "[*] Expired certs: $(wc -l < /workspace/output/${TARGET}_expired_certs.txt)"
echo "[*] Self-signed certs: $(wc -l < /workspace/output/${TARGET}_selfsigned_certs.txt)"
echo "[*] Weak TLS hosts: $(wc -l < /workspace/output/${TARGET}_weak_tls.txt)"
```

## Phase 5: Issuer Pattern Analysis and Cross-Correlation
```bash
TARGET=TARGET

echo "[*] Analyzing certificate issuer patterns"

# Cross-reference CT subdomains with subfinder
subfinder -d $TARGET -all -silent | sort -u > /workspace/output/${TARGET}_subfinder_compare.txt

# Unique to CT (not found by subfinder)
comm -23 \
  <(sort /workspace/output/${TARGET}_ct_subdomains.txt) \
  <(sort /workspace/output/${TARGET}_subfinder_compare.txt) \
  > /workspace/output/${TARGET}_ct_only_subs.txt

echo "[*] Subdomains unique to CT logs (not in subfinder): $(wc -l < /workspace/output/${TARGET}_ct_only_subs.txt)"
cat /workspace/output/${TARGET}_ct_only_subs.txt

# Identify organization names from issuer field
cat /workspace/output/${TARGET}_ct_issuers.txt | head -20

# Check cert for multiple ports
for PORT in 443 8443 8080 4443 9443; do
  RESULT=$(echo | timeout 5 openssl s_client -connect ${TARGET}:${PORT} -servername ${TARGET} 2>/dev/null \
    | openssl x509 -noout -subject 2>/dev/null)
  if [ -n "$RESULT" ]; then
    echo "[+] TLS on port $PORT: $RESULT"
  fi
done | tee /workspace/output/${TARGET}_multi_port_tls.txt

# Merge all discovered subdomains
cat /workspace/output/${TARGET}_cert_sans.txt \
    /workspace/output/${TARGET}_ct_subdomains.txt \
    /workspace/output/${TARGET}_tlsx_sans.txt \
  | sort -u > /workspace/output/${TARGET}_cert_all_subdomains.txt

echo "[*] Total unique subdomains from cert analysis: $(wc -l < /workspace/output/${TARGET}_cert_all_subdomains.txt)"
```

## Report Template
```
Target: TARGET
Date: $(date -u +"%Y-%m-%d %H:%M UTC")
Technique: TLS/SSL Certificate Intelligence

=== Certificate Summary ===
Subject CN:       ___
Issuer:           ___
Valid From:       ___
Valid Until:      ___
SHA-256 Fingerprint: ___

=== SAN Hostnames ===
Total SANs:       ___
Wildcard Entries:  ___
[List all SANs]

=== Certificate Transparency ===
Total CT Entries:      ___
Unique Subdomains:     ___
CT-Only Subdomains:    ___  (not found via passive enum)
Unique Issuers:        ___
Recently Issued Certs: ___

=== Security Issues ===
Expired Certificates:    ___
Self-Signed Certificates: ___
Weak TLS (1.0/1.1):     ___
Mismatched Hostnames:    ___

=== Recommendations ===
- Renew expired certificates immediately
- Replace self-signed certificates with CA-issued ones
- Disable TLS 1.0 and 1.1 across all endpoints
- Review CT logs regularly for unauthorized certificate issuance
- Implement CAA DNS records to restrict authorized CAs

=== Output Files ===
- /workspace/output/TARGET_cert_chain.pem
- /workspace/output/TARGET_cert_summary.txt
- /workspace/output/TARGET_cert_sans.txt
- /workspace/output/TARGET_ct_subdomains.txt
- /workspace/output/TARGET_ct_issuers.txt
- /workspace/output/TARGET_tlsx_full.json
- /workspace/output/TARGET_expired_certs.txt
- /workspace/output/TARGET_cert_all_subdomains.txt
```
