# Network Topology Mapping

## Overview
Network topology mapping identifies the infrastructure components between the attacker and the target — load balancers, reverse proxies, CDNs, WAFs, and routing paths. Understanding the topology helps plan attacks that bypass security layers, identify single points of failure, and reveal hidden origin servers behind CDN or proxy infrastructure. This reconnaissance combines active probing (traceroute, HTTP analysis) with passive fingerprinting to build a comprehensive network architecture diagram.

## Prerequisites
```bash
# Core networking tools
sudo apt-get install -y traceroute mtr nmap curl jq dnsutils

# WAF detection
pip install wafw00f --break-system-packages

# httpx for HTTP probing
go install github.com/projectdiscovery/httpx/cmd/httpx@latest

# Additional tools
sudo apt-get install -y hping3 tcptraceroute whois

mkdir -p /workspace/output
```

## Phase 1: Traceroute Analysis
```bash
TARGET=TARGET

echo "[*] Performing multi-protocol traceroute analysis"

# Standard ICMP traceroute
traceroute -m 30 $TARGET 2>&1 | tee /workspace/output/${TARGET}_traceroute_icmp.txt

# TCP traceroute on port 443 (bypasses ICMP filtering)
tcptraceroute $TARGET 443 2>&1 | tee /workspace/output/${TARGET}_traceroute_tcp443.txt

# TCP traceroute on port 80
tcptraceroute $TARGET 80 2>&1 | tee /workspace/output/${TARGET}_traceroute_tcp80.txt

# MTR for continuous path analysis (10 cycles)
mtr -r -c 10 --no-dns $TARGET | tee /workspace/output/${TARGET}_mtr.txt

# MTR with DNS resolution
mtr -r -c 10 $TARGET | tee /workspace/output/${TARGET}_mtr_dns.txt

# Extract unique hops (excluding * and destination)
grep -oP '\d+\.\d+\.\d+\.\d+' /workspace/output/${TARGET}_traceroute_icmp.txt \
  | sort -u | tee /workspace/output/${TARGET}_hops.txt

echo "[*] Unique hops identified: $(wc -l < /workspace/output/${TARGET}_hops.txt)"

# Identify ASN for each hop
while IFS= read -r hop_ip; do
  ASN=$(whois -h whois.cymru.com " -v $hop_ip" 2>/dev/null | tail -1)
  echo "$hop_ip | $ASN"
done < /workspace/output/${TARGET}_hops.txt \
  | tee /workspace/output/${TARGET}_hop_asn.txt
```

## Phase 2: Load Balancer Detection
```bash
TARGET=TARGET

echo "[*] Detecting load balancers"

# Multiple DNS resolutions to detect round-robin
echo "=== DNS Round-Robin Check ===" > /workspace/output/${TARGET}_loadbalancer.txt
for i in $(seq 1 10); do
  dig +short $TARGET A
  sleep 1
done | sort | uniq -c | sort -rn \
  | tee -a /workspace/output/${TARGET}_loadbalancer.txt

# Compare response headers across multiple requests
echo "=== HTTP Header Variance ===" >> /workspace/output/${TARGET}_loadbalancer.txt
for i in $(seq 1 5); do
  echo "--- Request $i ---"
  curl -sI "https://${TARGET}/" 2>/dev/null \
    | grep -iE "^(Server|X-Served-By|X-Backend|X-Cache|Via|X-Amz|X-Request-Id|Set-Cookie):"
  sleep 1
done | tee -a /workspace/output/${TARGET}_loadbalancer.txt

# Check for sticky session cookies
echo "=== Session Cookie Analysis ===" >> /workspace/output/${TARGET}_loadbalancer.txt
curl -sI "https://${TARGET}/" 2>/dev/null \
  | grep -i "set-cookie" \
  | grep -iE "(JSESSIONID|PHPSESSID|ASP\.NET|AWSALB|SERVERID|BIGipServer|route)" \
  | tee -a /workspace/output/${TARGET}_loadbalancer.txt

# Detect specific load balancer signatures
COOKIES=$(curl -sI "https://${TARGET}/" 2>/dev/null | grep -i "set-cookie")
if echo "$COOKIES" | grep -qi "BIGipServer"; then
  echo "[+] F5 BIG-IP detected (BIGipServer cookie)" >> /workspace/output/${TARGET}_loadbalancer.txt
fi
if echo "$COOKIES" | grep -qi "AWSALB"; then
  echo "[+] AWS ALB detected (AWSALB cookie)" >> /workspace/output/${TARGET}_loadbalancer.txt
fi
if echo "$COOKIES" | grep -qi "SERVERID"; then
  echo "[+] HAProxy detected (SERVERID cookie)" >> /workspace/output/${TARGET}_loadbalancer.txt
fi
```

## Phase 3: Reverse Proxy and CDN Detection
```bash
TARGET=TARGET

echo "[*] Identifying reverse proxies and CDN infrastructure"

# HTTP response header analysis
HEADERS=$(curl -sI "https://${TARGET}/" 2>/dev/null)
echo "$HEADERS" | tee /workspace/output/${TARGET}_response_headers.txt

# CDN detection via headers
echo "=== CDN Indicators ===" > /workspace/output/${TARGET}_cdn.txt

echo "$HEADERS" | grep -qi "cloudflare" && echo "[+] Cloudflare detected" >> /workspace/output/${TARGET}_cdn.txt
echo "$HEADERS" | grep -qi "cf-ray" && echo "[+] Cloudflare (CF-Ray header)" >> /workspace/output/${TARGET}_cdn.txt
echo "$HEADERS" | grep -qi "akamai" && echo "[+] Akamai detected" >> /workspace/output/${TARGET}_cdn.txt
echo "$HEADERS" | grep -qi "x-amz-cf" && echo "[+] AWS CloudFront detected" >> /workspace/output/${TARGET}_cdn.txt
echo "$HEADERS" | grep -qi "fastly" && echo "[+] Fastly detected" >> /workspace/output/${TARGET}_cdn.txt
echo "$HEADERS" | grep -qi "x-cache.*cloudfront" && echo "[+] CloudFront (X-Cache)" >> /workspace/output/${TARGET}_cdn.txt
echo "$HEADERS" | grep -qi "x-sucuri" && echo "[+] Sucuri detected" >> /workspace/output/${TARGET}_cdn.txt
echo "$HEADERS" | grep -qi "x-cdn" && echo "[+] Generic CDN (X-CDN header)" >> /workspace/output/${TARGET}_cdn.txt
echo "$HEADERS" | grep -qi "x-varnish" && echo "[+] Varnish Cache detected" >> /workspace/output/${TARGET}_cdn.txt
echo "$HEADERS" | grep -qi "x-nginx" && echo "[+] Nginx reverse proxy detected" >> /workspace/output/${TARGET}_cdn.txt

# IP-based CDN detection via ASN lookup
TARGET_IP=$(dig +short $TARGET A | head -1)
ASN_INFO=$(whois -h whois.cymru.com " -v $TARGET_IP" 2>/dev/null | tail -1)
echo "Target IP: $TARGET_IP" >> /workspace/output/${TARGET}_cdn.txt
echo "ASN: $ASN_INFO" >> /workspace/output/${TARGET}_cdn.txt

# Check for common CDN CNAME patterns
dig $TARGET CNAME +short | tee -a /workspace/output/${TARGET}_cdn.txt

cat /workspace/output/${TARGET}_cdn.txt
```

## Phase 4: Origin Server Discovery (Behind CDN)
```bash
TARGET=TARGET

echo "[*] Attempting to discover origin server behind CDN"

# Check historical DNS records for pre-CDN IPs
# (Using SecurityTrails, ViewDNS, or similar via API if available)

# Check for direct IP exposure via subdomains
for sub in direct origin backend api mail ftp cpanel webmail ns1 ns2 staging dev; do
  IP=$(dig +short ${sub}.${TARGET} A 2>/dev/null)
  if [ -n "$IP" ]; then
    CDN_IP=$(dig +short ${TARGET} A | head -1)
    if [ "$IP" != "$CDN_IP" ]; then
      echo "[+] ${sub}.${TARGET} -> $IP (different from CDN: $CDN_IP)"
    fi
  fi
done | tee /workspace/output/${TARGET}_origin_search.txt

# Check MX record IPs (mail servers often share origin network)
dig +short $TARGET MX | awk '{print $2}' | while read mx; do
  mx_ip=$(dig +short "$mx" A | head -1)
  echo "MX: $mx -> $mx_ip"
done | tee -a /workspace/output/${TARGET}_origin_search.txt

# Check SPF record for IP ranges
dig +short $TARGET TXT | grep -i "v=spf" \
  | grep -oP 'ip4:\K[^\s]+' \
  | tee -a /workspace/output/${TARGET}_origin_search.txt

# Attempt direct IP access with Host header
if [ -s /workspace/output/${TARGET}_origin_search.txt ]; then
  while IFS= read -r potential_ip; do
    IP_ONLY=$(echo "$potential_ip" | grep -oP '\d+\.\d+\.\d+\.\d+' | head -1)
    if [ -n "$IP_ONLY" ]; then
      STATUS=$(curl -sk -o /dev/null -w "%{http_code}" -H "Host: ${TARGET}" "https://${IP_ONLY}/" 2>/dev/null)
      echo "Direct access $IP_ONLY (Host: ${TARGET}): HTTP $STATUS"
    fi
  done < /workspace/output/${TARGET}_origin_search.txt \
    | tee /workspace/output/${TARGET}_origin_verification.txt
fi
```

## Phase 5: WAF Detection and Fingerprinting
```bash
TARGET=TARGET

echo "[*] Detecting Web Application Firewall"

# wafw00f detection
wafw00f "https://${TARGET}" -a \
  | tee /workspace/output/${TARGET}_waf.txt

# Manual WAF detection via malicious payload
echo "=== Manual WAF Probing ===" >> /workspace/output/${TARGET}_waf.txt

# XSS test payload
XSS_STATUS=$(curl -sk -o /dev/null -w "%{http_code}" "https://${TARGET}/?q=<script>alert(1)</script>" 2>/dev/null)
echo "XSS payload response: HTTP $XSS_STATUS" >> /workspace/output/${TARGET}_waf.txt

# SQLi test payload
SQLI_STATUS=$(curl -sk -o /dev/null -w "%{http_code}" "https://${TARGET}/?id=1'OR'1'='1" 2>/dev/null)
echo "SQLi payload response: HTTP $SQLI_STATUS" >> /workspace/output/${TARGET}_waf.txt

# Path traversal
LFI_STATUS=$(curl -sk -o /dev/null -w "%{http_code}" "https://${TARGET}/?file=../../etc/passwd" 2>/dev/null)
echo "LFI payload response: HTTP $LFI_STATUS" >> /workspace/output/${TARGET}_waf.txt

# Check for WAF-specific error pages
curl -sk "https://${TARGET}/?q=<script>alert(1)</script>" 2>/dev/null \
  | grep -iE "(blocked|denied|forbidden|firewall|waf|security|captcha|challenge)" \
  | head -5 >> /workspace/output/${TARGET}_waf.txt

# Nmap WAF detection scripts
nmap --script=http-waf-detect,http-waf-fingerprint -p 443 $TARGET \
  | tee -a /workspace/output/${TARGET}_waf.txt

cat /workspace/output/${TARGET}_waf.txt
```

## Phase 6: Compile Topology Map
```bash
TARGET=TARGET

echo "[*] Compiling network topology summary"

cat <<TOPOLOGY > /workspace/output/${TARGET}_topology.txt
=== Network Topology Map: $TARGET ===
Generated: $(date -u +"%Y-%m-%d %H:%M UTC")

--- Client -> Internet ---
Hops: $(wc -l < /workspace/output/${TARGET}_hops.txt) intermediate nodes
Path: $(head -5 /workspace/output/${TARGET}_traceroute_icmp.txt)

--- CDN / WAF Layer ---
$(cat /workspace/output/${TARGET}_cdn.txt)
$(grep -E "^\[" /workspace/output/${TARGET}_waf.txt)

--- Load Balancer ---
$(cat /workspace/output/${TARGET}_loadbalancer.txt | head -20)

--- Origin Server(s) ---
$(cat /workspace/output/${TARGET}_origin_search.txt 2>/dev/null || echo "No origin discovered")

--- IP Resolution ---
Primary IP: $(dig +short $TARGET A | head -1)
All IPs:    $(dig +short $TARGET A | tr '\n' ', ')
TOPOLOGY

cat /workspace/output/${TARGET}_topology.txt
```

## Report Template
```
Target: TARGET
Date: $(date -u +"%Y-%m-%d %H:%M UTC")
Technique: Network Topology Mapping

=== Routing Path ===
Total Hops:         ___
Notable ASNs:       ___
Routing Anomalies:  ___

=== CDN / Proxy Layer ===
CDN Provider:       ___
Reverse Proxy:      ___
Cache Behavior:     ___

=== Load Balancing ===
Type:               [Round-Robin / Sticky / None]
Backend Variance:   [YES / NO]
Cookie-based:       ___

=== WAF Detection ===
WAF Present:        [YES / NO]
WAF Product:        ___
Bypass Potential:   ___

=== Origin Server ===
Origin IP(s):       ___
Discovery Method:   ___
Direct Accessible:  [YES / NO]

=== Topology Diagram ===
Client -> [CDN: ___] -> [WAF: ___] -> [LB: ___] -> [Origin: ___]

=== Output Files ===
- /workspace/output/TARGET_traceroute_icmp.txt
- /workspace/output/TARGET_mtr.txt
- /workspace/output/TARGET_loadbalancer.txt
- /workspace/output/TARGET_cdn.txt
- /workspace/output/TARGET_waf.txt
- /workspace/output/TARGET_origin_search.txt
- /workspace/output/TARGET_topology.txt
```
