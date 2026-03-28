#!/bin/bash
# recon_kaczuszka_v8.sh - Zoptymalizowany skrypt reconu (Wersja 8.0 - Mobile + Radar Mode)
# Usage: ./recon_kaczuszka_v8.sh <TARGET_IP> lub <TARGET_SUBNET/CIDR>
# Projekt: /Rucky

TARGET=$1

if [ -z "$TARGET" ]; then
  echo "[!] Podaj IP targetu (np. 192.168.101.50) lub podsieć do zwiadu (np. 192.168.101.0/24)"
  exit 1
fi

# Wczytywanie konfiguracji z fallbackiem
SCRIPT_DIR="$(dirname "$0")"
if [ -f "$SCRIPT_DIR/config.cfg" ]; then
  source "$SCRIPT_DIR/config.cfg"
else
  echo "[!] Brak pliku config.cfg. Używam bezpiecznych wartości domyślnych dla środowiska mobilnego."
  WORDLIST="/usr/share/wordlists/dirb/common.txt"
  FFUF_THREADS=20
  UDP_TOP_PORTS=100
  MIN_RATE=400
  CURL_TIMEOUT=5
  NIKTO_TIMEOUT=300
fi

OUTDIR="$HOME/recon_$(date +%Y%m%d_%H%M%S)"
mkdir -p "$OUTDIR"
LOG="$OUTDIR/full_report.txt"
START_TIME=$(date +%s)
NIKTO_PIDS=()

# ─────────────────────────────────────────────
# Kolory
RED='\033[0;31m'; GREEN='\033[0;32m'
YELLOW='\033[1;33m'; CYAN='\033[0;36m'; NC='\033[0m'

log() { echo -e "$1" | tee -a "$LOG"; }

log "${CYAN}============================================${NC}"
log "${CYAN} RECON KACZUSZKA v8 START: $TARGET @ $(date)${NC}"
log "${CYAN}============================================${NC}"

# ─────────────────────────────────────────────
# TRYB RADARU (Skanowanie całej podsieci)
if [[ "$TARGET" == *"/"* ]]; then
  log "\n${YELLOW}[*] TRYB RADARU: Skanowanie podsieci $TARGET${NC}"
  log "${CYAN}Wykryto maskę podsieci. Wykonuję szybki skan ARP (Host Discovery)...${NC}"
  
  # Używamy -oN aby móc łatwo wyciągnąć adresy MAC i nazwy producentów
  nmap -sn -PR "$TARGET" -T4 -oN "$OUTDIR/alive_hosts.txt" > /dev/null
  
  log "\n${GREEN}[+] Aktywne urządzenia w sieci:${NC}"
  
  # Parsowanie wyników Nmapa do czytelnej listy: IP -> MAC (Producent)
  awk '/scan report for/ {ip=$5; if($6!=""){ip=ip" "$6}} /MAC Address:/ {print ip " -> " $3 " " $4 " " $5 " " $6}' "$OUTDIR/alive_hosts.txt" | tee -a "$LOG"
  
  log "\n${YELLOW}[*] Zakończono zwiad. Wybierz interesujący Cię adres IP i uruchom skrypt ponownie (bez maski podsieci), aby wykonać pełny skan.${NC}"
  log "${CYAN}============================================${NC}"
  exit 0
fi

# ─────────────────────────────────────────────
# 0. Liveness check
log "\n${YELLOW}[*] 0. LIVENESS CHECK${NC}"
if ! ping -c 1 -W 2 "$TARGET" &>/dev/null; then
  log "${RED}[!] Host nie odpowiada na ping — kontynuuję z -Pn.${NC}"
else
  log "${GREEN}[+] Host odpowiada na ping.${NC}"
fi

# 1. ARP
log "\n${YELLOW}[*] 1. ARP${NC}"
arp -a "$TARGET" 2>/dev/null | tee -a "$LOG"

# ─────────────────────────────────────────────
# 2. Szybki skan TCP (Discovery)
log "\n${YELLOW}[*] 2. SZYBKI SKAN PORTÓW TCP (Discovery)${NC}"
nmap -p- --min-rate "$MIN_RATE" -T4 -n -Pn \
  -oG "$OUTDIR/nmap_all_ports.txt" "$TARGET" | tee -a "$LOG"

PORTS=$(grep '/open' "$OUTDIR/nmap_all_ports.txt" \
  | grep -oP '\d+(?=/open)' | tr '\n' ',' | sed 's/,$//')

if [ -z "$PORTS" ]; then
  log "${RED}[-] Nie znaleziono otwartych portów TCP.${NC}"
else
  log "${GREEN}[+] Otwarte porty TCP: $PORTS${NC}"

  # 3. Głęboki skan tylko na otwartych portach (Zoptymalizowany pod omijanie filtrów)
  log "\n${YELLOW}[*] 3. GŁĘBOKI SKAN TCP (Wersje, OS, NSE, XML)${NC}"
nmap -p "$PORTS" -sV -sC -O -T3 --max-rate 300 --max-retries 2 \
    -oN "$OUTDIR/nmap_detailed.txt" \
    -oX "$OUTDIR/report.xml" "$TARGET" | tee -a "$LOG"
fi

# ─────────────────────────────────────────────
# 4. UDP
log "\n${YELLOW}[*] 4. SKAN UDP (TOP $UDP_TOP_PORTS)${NC}"
nmap -sU --top-ports "$UDP_TOP_PORTS" -T4 --max-retries 1 \
  -oN "$OUTDIR/nmap_udp.txt" "$TARGET" | tee -a "$LOG"

# ─────────────────────────────────────────────
# 5. Web Recon (z Nikto w tle!)
log "\n${YELLOW}[*] 5. WEB RECON (HTTP/HTTPS, WAF, SSL, Fuzzing, Nikto w tle)${NC}"
for PORT in 80 8080 443 8443 27998; do
  if echo ",${PORTS}," | grep -q ",${PORT},"; then
    log "\n${CYAN}--- Port $PORT ---${NC}"

    PROTO="http"
    [[ "$PORT" -eq 443 || "$PORT" -eq 8443 || "$PORT" -eq 27998 ]] && PROTO="https"
    URL="${PROTO}://${TARGET}:${PORT}"

    # Banner
    curl -sk --max-time "$CURL_TIMEOUT" -I "$URL" 2>/dev/null | tee -a "$LOG"

    # WhatWeb
    command -v whatweb &>/dev/null && \
      whatweb --color=NEVER "$URL" 2>/dev/null | tee -a "$LOG"

    # WAF
    if command -v wafw00f &>/dev/null; then
      log "[*] WAF detection..."
      wafw00f "$URL" > "$OUTDIR/waf_$PORT.txt" 2>/dev/null
      grep -i "is behind\|No WAF" "$OUTDIR/waf_$PORT.txt" | tee -a "$LOG"
    fi

    # SSL
    if [[ "$PROTO" == "https" ]] && command -v sslscan &>/dev/null; then
      log "[*] SSLScan..."
      sslscan --no-colour "$TARGET:$PORT" > "$OUTDIR/ssl_$PORT.txt" 2>/dev/null
      grep -E "SSLv|TLSv|Heartbleed|POODLE" "$OUTDIR/ssl_$PORT.txt" | tee -a "$LOG"
    fi

    # Nikto W TLE
    if command -v nikto &>/dev/null; then
      log "[*] Nikto uruchamiany w tle (PID zapisany)..."
      nikto -h "$URL" -output "$OUTDIR/nikto_$PORT.txt" \
        -nocolor -maxtime "$NIKTO_TIMEOUT" 2>/dev/null &
      NIKTO_PIDS+=($!)
    fi

    # Fuzzing ze zmodyfikowanymi limitami
    if [ -f "$WORDLIST" ]; then
      if command -v ffuf &>/dev/null; then
        log "[*] ffuf fuzzing $URL (zabezpieczone rate limitem)"
        ffuf -w "$WORDLIST" -u "$URL/FUZZ" \
          -mc 200,301,302,403 -t "$FFUF_THREADS" -rate 50 \
          -o "$OUTDIR/ffuf_$PORT.json" 2>/dev/null | tee -a "$LOG"
      elif command -v gobuster &>/dev/null; then
        log "[*] gobuster fuzzing $URL"
        gobuster dir -u "$URL" -w "$WORDLIST" \
          -t "$FFUF_THREADS" -q -k \
          -o "$OUTDIR/gobuster_$PORT.txt" | tee -a "$LOG"
      fi
    fi
  fi
done

# ─────────────────────────────────────────────
# 6. SMB
if echo ",${PORTS}," | grep -qE ",445,|,139,"; then
  log "\n${YELLOW}[*] 6. SMB ENUM${NC}"
  nmap --script smb-enum-shares,smb-enum-users,smb-os-discovery \
    -p 445,139 -oN "$OUTDIR/smb.txt" "$TARGET" | tee -a "$LOG"

  if command -v enum4linux &>/dev/null; then
    log "[*] enum4linux..."
    enum4linux -a "$TARGET" > "$OUTDIR/enum4linux.txt" 2>/dev/null
  fi
fi

# ─────────────────────────────────────────────
# 7. NFS
if echo ",${PORTS}," | grep -qE ",111,|,2049,"; then
  log "\n${YELLOW}[*] 7. NFS ENUM (showmount)${NC}"
  command -v showmount &>/dev/null && \
    showmount -e "$TARGET" | tee -a "$LOG" "$OUTDIR/nfs_shares.txt"
fi

# ─────────────────────────────────────────────
# 8. SNMP
log "\n${YELLOW}[*] 8. SNMP (UDP 161)${NC}"
if nmap -sU -p 161 --min-rate "$MIN_RATE" -T4 "$TARGET" 2>/dev/null | grep -qE "open"; then
  log "${GREEN}[+] SNMP otwarty. snmpwalk (community: public)...${NC}"
  command -v snmpwalk &>/dev/null && \
    snmpwalk -c public -v2c "$TARGET" 1.3.6.1.2.1.1 \
      > "$OUTDIR/snmp_system_info.txt" 2>/dev/null
fi

# ─────────────────────────────────────────────
# 9. mDNS
log "\n${YELLOW}[*] 9. mDNS${NC}"
command -v avahi-browse &>/dev/null && \
  avahi-browse -a -t 2>/dev/null | grep "$TARGET" | tee -a "$LOG"

# ─────────────────────────────────────────────
# 10. Searchsploit
log "\n${YELLOW}[*] 10. SEARCHSPLOIT (analiza XML)${NC}"
if command -v searchsploit &>/dev/null && [ -f "$OUTDIR/report.xml" ]; then
  if grep -q "version=" "$OUTDIR/report.xml"; then
    searchsploit --nmap "$OUTDIR/report.xml" > "$OUTDIR/searchsploit_results.txt" 2>/dev/null
    EXPLOIT_COUNT=$(grep -c "EDB-ID" "$OUTDIR/searchsploit_results.txt" 2>/dev/null)
    EXPLOIT_COUNT=${EXPLOIT_COUNT:-0}
    
    log "${GREEN}[+] Znaleziono potencjalnych exploitów: $EXPLOIT_COUNT${NC}"
    if [ "$EXPLOIT_COUNT" -gt 0 ]; then
      cat "$OUTDIR/searchsploit_results.txt" | tee -a "$LOG"
    fi
  else
    log "${RED}[-] Brak zidentyfikowanych wersji usług. Pomijam Searchsploit.${NC}"
    EXPLOIT_COUNT=0
  fi
fi

# ─────────────────────────────────────────────
# 11. Czekamy na Nikto
if [ ${#NIKTO_PIDS[@]} -gt 0 ]; then
  log "\n${YELLOW}[*] 11. Czekam na zakończenie Nikto (max ${NIKTO_TIMEOUT}s)...${NC}"
  for PID in "${NIKTO_PIDS[@]}"; do
    wait "$PID" 2>/dev/null
  done
  log "${GREEN}[+] Nikto zakończony.${NC}"
fi

# ─────────────────────────────────────────────
# 12. Raport HTML
log "\n${YELLOW}[*] 12. RAPORT HTML${NC}"
if [ -f "$OUTDIR/report.xml" ] && command -v xsltproc &>/dev/null; then
  xsltproc /usr/share/nmap/nmap.xsl "$OUTDIR/report.xml" \
    > "$OUTDIR/report.html" 2>/dev/null
  log "${GREEN}[+] Raport HTML: $OUTDIR/report.html${NC}"
fi

# ─────────────────────────────────────────────
# PODSUMOWANIE
END_TIME=$(date +%s)
DURATION=$((END_TIME - START_TIME))

log "\n${CYAN}============================================${NC}"
log "${CYAN} PODSUMOWANIE v8${NC}"
log "${CYAN}============================================${NC}"
log "  Target:         $TARGET"
log "  Otwarte TCP:    ${PORTS:-brak}"
log "  Exploity:       ${EXPLOIT_COUNT:-0} znalezionych"
log "  Wyniki w:       $OUTDIR"
log "  Czas skanu:     ${DURATION}s ($(( DURATION/60 ))m $(( DURATION%60 ))s)"
[ -f "$OUTDIR/report.html" ] && log "  Raport HTML:    $OUTDIR/report.html"
log "${CYAN}============================================${NC}"