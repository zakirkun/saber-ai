# Advanced Port Scanning and Service Fingerprinting

## Overview
Port scanning and service fingerprinting systematically identify open network ports and the services running behind them, including software names, versions, and operating system details. This is the foundational active reconnaissance technique that maps the target's network attack surface. By combining high-speed SYN scanning with deep version detection, OS fingerprinting, and banner grabbing, this playbook produces a comprehensive service inventory that drives vulnerability identification and exploitation planning.

## Prerequisites
```bash
# Nmap — the gold standard for port scanning
sudo apt-get install -y nmap

# Masscan — high-speed SYN scanner
sudo apt-get install -y masscan

# Netcat — banner grabbing
sudo apt-get install -y netcat-openbsd

# RustScan — fast port scanner with nmap integration
# wget https://github.com/RustScan/RustScan/releases/latest/download/rustscan_*_amd64.deb
# sudo dpkg -i rustscan_*.deb

# httpx for HTTP service identification
go install github.com/projectdiscovery/httpx/cmd/httpx@latest

# naabu — fast port scanner from ProjectDiscovery
go install github.com/projectdiscovery/naabu/v2/cmd/naabu@latest

mkdir -p /workspace/output
```

## Phase 1: High-Speed SYN Scan with Masscan
```bash
TARGET=TARGET

echo "[*] Phase 1: High-speed SYN scan with masscan"

# Resolve target to IP
TARGET_IP=$(dig +short $TARGET A | head -1)
echo "[*] Target IP: $TARGET_IP"

# Full port range SYN scan (all 65535 ports)
sudo masscan -p1-65535 $TARGET_IP \
  --rate=10000 \
  --wait 5 \
  -oJ /workspace/output/${TARGET}_masscan.json \
  | tee /workspace/output/${TARGET}_masscan_stdout.txt

# Parse masscan results
cat /workspace/output/${TARGET}_masscan.json \
  | jq -r '.[] | select(.ports) | .ports[] | "\(.port)/\(.proto)"' 2>/dev/null \
  | sort -t/ -k1 -n \
  | tee /workspace/output/${TARGET}_open_ports.txt

echo "[*] Open ports discovered: $(wc -l < /workspace/output/${TARGET}_open_ports.txt)"

# Extract just port numbers for nmap follow-up
awk -F/ '{print $1}' /workspace/output/${TARGET}_open_ports.txt \
  | tr '\n' ',' | sed 's/,$//' \
  > /workspace/output/${TARGET}_port_list.txt

echo "[*] Port list: $(cat /workspace/output/${TARGET}_port_list.txt)"

# Alternative: naabu for fast scanning
naabu -host $TARGET -p - -silent \
  | tee /workspace/output/${TARGET}_naabu_ports.txt
```

## Phase 2: Service Version Detection with Nmap
```bash
TARGET=TARGET
PORTS=$(cat /workspace/output/${TARGET}_port_list.txt)

echo "[*] Phase 2: Service version detection with nmap -sV"

# Version detection on discovered ports
sudo nmap -sV -sC \
  -p "$PORTS" \
  --version-intensity 7 \
  --script-timeout 30s \
  -oN /workspace/output/${TARGET}_nmap_version.txt \
  -oX /workspace/output/${TARGET}_nmap_version.xml \
  -oG /workspace/output/${TARGET}_nmap_version.gnmap \
  $TARGET

echo "[*] Nmap version scan complete"
cat /workspace/output/${TARGET}_nmap_version.txt

# Extract service summary
grep "open" /workspace/output/${TARGET}_nmap_version.txt \
  | grep -v "^#" \
  | tee /workspace/output/${TARGET}_services.txt

echo "[*] Services identified: $(wc -l < /workspace/output/${TARGET}_services.txt)"

# Run vulnerability detection scripts on key services
sudo nmap -sV --script=vulners,vulscan \
  -p "$PORTS" \
  -oN /workspace/output/${TARGET}_nmap_vulns.txt \
  $TARGET 2>/dev/null

echo "[*] Vulnerability scan results saved"
```

## Phase 3: OS Fingerprinting
```bash
TARGET=TARGET

echo "[*] Phase 3: Operating system fingerprinting"

# TCP/IP stack OS fingerprinting
sudo nmap -O --osscan-guess --fuzzy \
  -oN /workspace/output/${TARGET}_nmap_os.txt \
  $TARGET

cat /workspace/output/${TARGET}_nmap_os.txt | grep -A 5 "OS details\|Running:\|OS CPE:"

# Alternative: combined version + OS detection
sudo nmap -A \
  -p "$(cat /workspace/output/${TARGET}_port_list.txt)" \
  -oN /workspace/output/${TARGET}_nmap_aggressive.txt \
  $TARGET

# Extract OS detection results
echo "=== OS Detection Summary ===" > /workspace/output/${TARGET}_os_fingerprint.txt
grep -E "^(OS|Running|OS CPE|Aggressive OS|Device type)" \
  /workspace/output/${TARGET}_nmap_os.txt \
  >> /workspace/output/${TARGET}_os_fingerprint.txt

# TTL-based OS guess
TTL=$(ping -c 1 $TARGET 2>/dev/null | grep -oP 'ttl=\K\d+')
echo "TTL: $TTL" >> /workspace/output/${TARGET}_os_fingerprint.txt
if [ -n "$TTL" ]; then
  if [ "$TTL" -le 64 ]; then
    echo "TTL suggests: Linux/Unix (TTL ~64)" >> /workspace/output/${TARGET}_os_fingerprint.txt
  elif [ "$TTL" -le 128 ]; then
    echo "TTL suggests: Windows (TTL ~128)" >> /workspace/output/${TARGET}_os_fingerprint.txt
  elif [ "$TTL" -le 255 ]; then
    echo "TTL suggests: Network device/Solaris (TTL ~255)" >> /workspace/output/${TARGET}_os_fingerprint.txt
  fi
fi

cat /workspace/output/${TARGET}_os_fingerprint.txt
```

## Phase 4: Banner Grabbing with Netcat
```bash
TARGET=TARGET

echo "[*] Phase 4: Banner grabbing with netcat"

echo "=== Banner Grab Results ===" > /workspace/output/${TARGET}_banners.txt

while IFS=/ read -r port proto; do
  [ -z "$port" ] && continue

  echo "[*] Grabbing banner on port $port..."

  # TCP banner grab with timeout
  BANNER=$(echo "" | timeout 5 nc -w 3 $TARGET "$port" 2>/dev/null | head -5)

  if [ -n "$BANNER" ]; then
    echo "Port $port/$proto:" >> /workspace/output/${TARGET}_banners.txt
    echo "$BANNER" >> /workspace/output/${TARGET}_banners.txt
    echo "---" >> /workspace/output/${TARGET}_banners.txt
  fi

done < /workspace/output/${TARGET}_open_ports.txt

# Targeted banner grabs for common protocols

# SSH banner
SSH_BANNER=$(echo "" | timeout 5 nc -w 3 $TARGET 22 2>/dev/null | head -1)
[ -n "$SSH_BANNER" ] && echo "SSH (22): $SSH_BANNER" >> /workspace/output/${TARGET}_banners.txt

# SMTP banner
SMTP_BANNER=$(echo "EHLO test" | timeout 5 nc -w 3 $TARGET 25 2>/dev/null | head -5)
[ -n "$SMTP_BANNER" ] && echo "SMTP (25): $SMTP_BANNER" >> /workspace/output/${TARGET}_banners.txt

# FTP banner
FTP_BANNER=$(echo "" | timeout 5 nc -w 3 $TARGET 21 2>/dev/null | head -1)
[ -n "$FTP_BANNER" ] && echo "FTP (21): $FTP_BANNER" >> /workspace/output/${TARGET}_banners.txt

# HTTP headers as banner
HTTP_BANNER=$(curl -sI "http://${TARGET}/" 2>/dev/null | head -10)
[ -n "$HTTP_BANNER" ] && echo -e "HTTP (80):\n$HTTP_BANNER" >> /workspace/output/${TARGET}_banners.txt

# HTTPS headers
HTTPS_BANNER=$(curl -sI "https://${TARGET}/" 2>/dev/null | head -10)
[ -n "$HTTPS_BANNER" ] && echo -e "HTTPS (443):\n$HTTPS_BANNER" >> /workspace/output/${TARGET}_banners.txt

cat /workspace/output/${TARGET}_banners.txt
```

## Phase 5: Unusual Port and Service Identification
```bash
TARGET=TARGET

echo "[*] Phase 5: Identifying unusual services"

# Define common ports to exclude
COMMON_PORTS="21,22,23,25,53,80,110,143,443,445,993,995,3306,3389,5432,8080,8443"

# Find unusual ports (not in common list)
echo "=== Unusual Ports ===" > /workspace/output/${TARGET}_unusual_ports.txt

while IFS=/ read -r port proto; do
  [ -z "$port" ] && continue
  if ! echo ",$COMMON_PORTS," | grep -q ",$port,"; then
    echo "$port/$proto" >> /workspace/output/${TARGET}_unusual_ports.txt
  fi
done < /workspace/output/${TARGET}_open_ports.txt

echo "[*] Unusual ports found: $(wc -l < /workspace/output/${TARGET}_unusual_ports.txt)"

# Deep scan unusual ports with all nmap scripts
UNUSUAL=$(awk -F/ '{print $1}' /workspace/output/${TARGET}_unusual_ports.txt | tr '\n' ',' | sed 's/,$//')

if [ -n "$UNUSUAL" ]; then
  echo "[*] Deep scanning unusual ports: $UNUSUAL"

  sudo nmap -sV -sC --version-all \
    -p "$UNUSUAL" \
    --script=banner,default,discovery \
    -oN /workspace/output/${TARGET}_unusual_services.txt \
    $TARGET

  cat /workspace/output/${TARGET}_unusual_services.txt
fi

# Check for common management interfaces on high ports
MGMT_PORTS="8080,8443,9090,9443,8888,10000,2082,2083,2086,2087,4848,7001,8000,8181,8880,9000,9200,9300,27017,6379,11211,5672,15672"

echo "[*] Checking management interface ports"
sudo nmap -sV -p "$MGMT_PORTS" \
  --open \
  -oN /workspace/output/${TARGET}_mgmt_ports.txt \
  $TARGET

grep "open" /workspace/output/${TARGET}_mgmt_ports.txt \
  | tee -a /workspace/output/${TARGET}_unusual_ports.txt

# HTTP service detection on all open ports
awk -F/ '{print $1}' /workspace/output/${TARGET}_open_ports.txt \
  | sed "s/^/${TARGET}:/" \
  | httpx -silent -status-code -title -tech-detect \
  | tee /workspace/output/${TARGET}_http_services.txt

echo "[*] HTTP services on non-standard ports: $(wc -l < /workspace/output/${TARGET}_http_services.txt)"
```

## Phase 6: Compile Service Inventory
```bash
TARGET=TARGET

echo "[*] Compiling comprehensive service inventory"

cat <<INVENTORY > /workspace/output/${TARGET}_service_inventory.txt
====================================================
  Service Inventory: $TARGET
  Generated: $(date -u +"%Y-%m-%d %H:%M UTC")
====================================================

--- Open Ports ---
$(cat /workspace/output/${TARGET}_open_ports.txt)

--- Service Versions ---
$(cat /workspace/output/${TARGET}_services.txt)

--- OS Fingerprint ---
$(cat /workspace/output/${TARGET}_os_fingerprint.txt)

--- Banner Analysis ---
$(cat /workspace/output/${TARGET}_banners.txt)

--- Unusual Services ---
$(cat /workspace/output/${TARGET}_unusual_ports.txt)

--- HTTP Services (All Ports) ---
$(cat /workspace/output/${TARGET}_http_services.txt 2>/dev/null)

--- Vulnerability Hints ---
$(grep -E "VULNERABLE|CVE-" /workspace/output/${TARGET}_nmap_vulns.txt 2>/dev/null || echo "No vulnerabilities detected by scripts")
INVENTORY

cat /workspace/output/${TARGET}_service_inventory.txt
```

## Report Template
```
Target: TARGET
Date: $(date -u +"%Y-%m-%d %H:%M UTC")
Technique: Advanced Port Scanning and Service Fingerprinting

=== Scan Summary ===
Total Ports Scanned: 65535
Open Ports Found:    ___
Services Identified: ___

=== Open Ports and Services ===
Port    | Protocol | Service     | Version
--------|----------|-------------|------------------
___     | TCP      | ___         | ___
[Repeat for each open port]

=== Operating System ===
Detected OS:     ___
Confidence:      ___%
TTL Estimate:    ___

=== Notable Banners ===
[List interesting banners with version details]

=== Unusual Ports ===
[List non-standard ports with identified services]

=== HTTP Services on Non-Standard Ports ===
[List all HTTP(S) services running on ports other than 80/443]

=== Vulnerability Indicators ===
[List CVEs or known vulnerabilities from version detection]

=== Recommendations ===
- Close unnecessary open ports
- Update services with known vulnerabilities
- Restrict management interfaces to internal networks
- Implement network segmentation
- Remove version banners from production services

=== Output Files ===
- /workspace/output/TARGET_masscan.json
- /workspace/output/TARGET_nmap_version.txt
- /workspace/output/TARGET_nmap_version.xml
- /workspace/output/TARGET_os_fingerprint.txt
- /workspace/output/TARGET_banners.txt
- /workspace/output/TARGET_unusual_ports.txt
- /workspace/output/TARGET_http_services.txt
- /workspace/output/TARGET_service_inventory.txt
```
