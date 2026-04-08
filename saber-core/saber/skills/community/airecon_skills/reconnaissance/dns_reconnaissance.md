# Deep DNS Reconnaissance

## Overview
DNS reconnaissance extracts the full DNS footprint of a target domain by enumerating every record type, attempting zone transfers, performing reverse lookups, and brute-forcing subdomains. DNS is the backbone of internet naming, and misconfigurations — such as open zone transfers, missing DNSSEC, or wildcard records — frequently reveal internal hostnames, mail infrastructure, service dependencies, and shadow IT assets that expand the attack surface considerably.

## Prerequisites
```bash
# Core DNS tools
sudo apt-get install -y dnsutils whois

# ProjectDiscovery tools
go install github.com/projectdiscovery/dnsx/cmd/dnsx@latest
go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest

# Mass DNS resolution
sudo apt-get install -y massdns
# OR: git clone https://github.com/blechschmidt/massdns.git && cd massdns && make

# ShuffleDNS (massdns wrapper with wildcard filtering)
go install github.com/projectdiscovery/shuffledns/cmd/shuffledns@latest

# Resolvers list
wget -q https://raw.githubusercontent.com/trickest/resolvers/main/resolvers-trusted.txt \
  -O /workspace/resolvers.txt

# Wordlist for brute-force
wget -q https://raw.githubusercontent.com/danielmiessler/SecLists/master/Discovery/DNS/subdomains-top1million-20000.txt \
  -O /workspace/dns_wordlist.txt

mkdir -p /workspace/output
```

## Phase 1: Enumerate All Record Types
```bash
TARGET=TARGET

echo "[*] Enumerating DNS record types for $TARGET"

for TYPE in A AAAA MX TXT NS SOA SRV CNAME CAA PTR NAPTR DNSKEY; do
  echo "--- $TYPE Records ---"
  dig +noall +answer $TARGET $TYPE | tee -a /workspace/output/${TARGET}_dns_records.txt
done

# Comprehensive single-shot with dnsx
echo "$TARGET" | dnsx -recon -silent | tee /workspace/output/${TARGET}_dnsx_recon.txt

# Extract nameservers for further probing
dig +short $TARGET NS | tee /workspace/output/${TARGET}_nameservers.txt
echo "[*] Nameservers:"
cat /workspace/output/${TARGET}_nameservers.txt

# Extract mail servers
dig +short $TARGET MX | tee /workspace/output/${TARGET}_mx_records.txt
echo "[*] Mail servers:"
cat /workspace/output/${TARGET}_mx_records.txt

# SPF, DKIM, DMARC analysis
dig +short $TARGET TXT | grep -i "v=spf" | tee /workspace/output/${TARGET}_spf.txt
dig +short _dmarc.$TARGET TXT | tee /workspace/output/${TARGET}_dmarc.txt
dig +short default._domainkey.$TARGET TXT | tee /workspace/output/${TARGET}_dkim.txt
```

## Phase 2: Zone Transfer Attempt
```bash
TARGET=TARGET

echo "[*] Attempting zone transfers against all nameservers"

while IFS= read -r ns; do
  ns_clean=$(echo "$ns" | sed 's/\.$//')
  echo "[*] Trying AXFR on $ns_clean..."

  dig @"$ns_clean" $TARGET AXFR +noall +answer \
    | tee /workspace/output/${TARGET}_zonetransfer_${ns_clean}.txt

  LINES=$(wc -l < /workspace/output/${TARGET}_zonetransfer_${ns_clean}.txt)
  if [ "$LINES" -gt 0 ]; then
    echo "[!] ZONE TRANSFER SUCCESSFUL on $ns_clean — $LINES records"
  else
    echo "[-] Zone transfer denied on $ns_clean"
  fi
done < /workspace/output/${TARGET}_nameservers.txt

# Also attempt IXFR (incremental)
NS_PRIMARY=$(head -1 /workspace/output/${TARGET}_nameservers.txt | sed 's/\.$//')
dig @"$NS_PRIMARY" $TARGET IXFR=0 +noall +answer \
  | tee /workspace/output/${TARGET}_ixfr.txt
```

## Phase 3: Reverse DNS Lookups
```bash
TARGET=TARGET

# Resolve target to IPs
dig +short $TARGET A | tee /workspace/output/${TARGET}_ips.txt

# For each IP, find the /24 network and do reverse lookups
while IFS= read -r ip; do
  SUBNET=$(echo "$ip" | awk -F. '{print $1"."$2"."$3}')
  echo "[*] Reverse DNS sweep on ${SUBNET}.0/24"

  for i in $(seq 1 254); do
    dig +short -x "${SUBNET}.${i}" 2>/dev/null
  done | grep -v "^$" | tee -a /workspace/output/${TARGET}_reverse_dns.txt

done < /workspace/output/${TARGET}_ips.txt

# Alternative: use dnsx for bulk reverse
cat /workspace/output/${TARGET}_ips.txt \
  | dnsx -ptr -silent -resp \
  | tee /workspace/output/${TARGET}_ptr_records.txt

echo "[*] Reverse DNS entries found: $(wc -l < /workspace/output/${TARGET}_reverse_dns.txt)"
```

## Phase 4: DNS Brute-Force with MassDNS / ShuffleDNS
```bash
TARGET=TARGET

echo "[*] DNS brute-force with shuffledns"

# ShuffleDNS wraps massdns with automatic wildcard filtering
shuffledns -d $TARGET \
  -w /workspace/dns_wordlist.txt \
  -r /workspace/resolvers.txt \
  -silent \
  | tee /workspace/output/${TARGET}_bruteforce_subs.txt

echo "[*] Brute-forced subdomains: $(wc -l < /workspace/output/${TARGET}_bruteforce_subs.txt)"

# Raw massdns for maximum speed (if shuffledns unavailable)
# sed "s/$/.${TARGET}/" /workspace/dns_wordlist.txt > /tmp/massdns_input.txt
# massdns -r /workspace/resolvers.txt -t A -o S /tmp/massdns_input.txt \
#   | tee /workspace/output/${TARGET}_massdns_raw.txt

# Resolve brute-forced subdomains for live hosts
cat /workspace/output/${TARGET}_bruteforce_subs.txt \
  | dnsx -silent -a -resp \
  | tee /workspace/output/${TARGET}_bruteforce_resolved.txt
```

## Phase 5: DNSSEC Validation
```bash
TARGET=TARGET

echo "[*] Checking DNSSEC configuration"

# Check for DNSKEY records
dig +dnssec $TARGET DNSKEY +short | tee /workspace/output/${TARGET}_dnskey.txt

if [ -s /workspace/output/${TARGET}_dnskey.txt ]; then
  echo "[+] DNSSEC keys found — validating chain"

  # Check DS record at parent
  dig +short $TARGET DS | tee /workspace/output/${TARGET}_ds_record.txt

  # Validate RRSIG
  dig +dnssec +sigchase $TARGET A 2>&1 | tee /workspace/output/${TARGET}_dnssec_validation.txt

  # Check NSEC/NSEC3 (can enable zone walking)
  dig $TARGET NSEC +short | tee -a /workspace/output/${TARGET}_nsec.txt
  dig $TARGET NSEC3PARAM +short | tee -a /workspace/output/${TARGET}_nsec3.txt

  if [ -s /workspace/output/${TARGET}_nsec.txt ]; then
    echo "[!] NSEC records present — zone walking may be possible"
  fi
else
  echo "[-] No DNSSEC configured for $TARGET"
fi
```

## Phase 6: Wildcard Detection and DNS Anomalies
```bash
TARGET=TARGET

echo "[*] Detecting DNS wildcards"

# Query a random non-existent subdomain
RANDOM_SUB=$(head /dev/urandom | tr -dc a-z | head -c 20)
WILDCARD_IP=$(dig +short "${RANDOM_SUB}.${TARGET}" A)

if [ -n "$WILDCARD_IP" ]; then
  echo "[!] WILDCARD detected — *.${TARGET} resolves to $WILDCARD_IP"
  echo "wildcard: $WILDCARD_IP" > /workspace/output/${TARGET}_wildcard.txt

  # Test multiple random names to confirm
  for i in $(seq 1 5); do
    RAND=$(head /dev/urandom | tr -dc a-z | head -c 15)
    dig +short "${RAND}.${TARGET}" A
  done | sort -u >> /workspace/output/${TARGET}_wildcard.txt
else
  echo "[-] No wildcard detected"
fi

# Check for DNS rebinding potential (short TTL)
echo "[*] Checking TTL values"
dig $TARGET A | grep -E "^${TARGET}" | awk '{print "TTL: "$2}' \
  | tee /workspace/output/${TARGET}_ttl.txt

# WHOIS for registrar info and nameserver history
whois $TARGET | tee /workspace/output/${TARGET}_whois.txt
```

## Report Template
```
Target: TARGET
Date: $(date -u +"%Y-%m-%d %H:%M UTC")
Technique: Deep DNS Reconnaissance

=== DNS Record Summary ===
A Records:     ___
AAAA Records:  ___
MX Records:    ___
NS Records:    ___
TXT Records:   ___
SOA Records:   ___
SRV Records:   ___
CNAME Records: ___

=== Zone Transfer ===
Status: [SUCCESSFUL / DENIED]
Nameservers Tested: ___
Records Extracted:  ___

=== Reverse DNS ===
PTR Records Found: ___
Internal Hostnames: [List any internal-looking names]

=== Subdomain Brute-Force ===
Wordlist Size:       ___
Subdomains Found:    ___
Resolved to Live IP: ___

=== DNSSEC Status ===
DNSSEC Enabled: [YES / NO]
NSEC Walking:   [POSSIBLE / NOT POSSIBLE]

=== Wildcard Detection ===
Wildcard Present: [YES / NO]
Wildcard IP:      ___

=== Critical Findings ===
[List zone transfer results, missing DNSSEC, wildcard abuse potential]

=== Output Files ===
- /workspace/output/TARGET_dns_records.txt
- /workspace/output/TARGET_nameservers.txt
- /workspace/output/TARGET_zonetransfer_*.txt
- /workspace/output/TARGET_reverse_dns.txt
- /workspace/output/TARGET_bruteforce_subs.txt
- /workspace/output/TARGET_dnssec_validation.txt
- /workspace/output/TARGET_wildcard.txt
- /workspace/output/TARGET_whois.txt
```
