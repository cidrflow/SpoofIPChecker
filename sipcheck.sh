#!/bin/bash

# Colors
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
NC='\033[0m'

# Check root
if [[ $EUID -ne 0 ]]; then
   echo -e "${RED}[!] This script must be run as root!${NC}"
   exit 1
fi

clear
echo -e "${CYAN}=====================================================${NC}"
echo -e "${CYAN}          SpoofIPChecker - uRPF & IP Scanner${NC}"
echo -e "${CYAN}           github.com/cidrflow/SpoofIPChecker${NC}"
echo -e "${CYAN}=====================================================${NC}"
echo -e "Select this server's role:"
echo -e "  ${GREEN}1)${NC} Foreign Server (Receiver / Listener)"
echo -e "  ${GREEN}2)${NC} Iran Server (Sender / Scanner)"
echo -e "  ${RED}0)${NC} Exit"
echo -e "${CYAN}=====================================================${NC}"
read -p "Enter choice [0-2]: " ROLE

case $ROLE in
    1)
        read -p "Enter UDP listening port [Default: 19999]: " PORT
        PORT=${PORT:-19999}

        if ! command -v tcpdump >/dev/null 2>&1; then
            echo -e "${YELLOW}[*] Installing tcpdump...${NC}"
            apt-get update -qq && apt-get install -y -qq tcpdump
        fi

        IFACE=$(ip route get 8.8.8.8 | awk '/dev/ {print $5; exit}')
        RAW_LOG="/tmp/raw_spoof.log"
        OUT_FILE="/root/valid_spoof_ips.txt"
        > "$RAW_LOG"

        echo -e "\n${GREEN}[+] Listening on interface$IFACE (UDP port $PORT)...${NC}"
        echo -e "${YELLOW}[!] Run option 2 on your Iran server now.${NC}"
        echo -e "${YELLOW}[!] Press Ctrl+C once the scan on Iran server finishes.${NC}\n"

        trap '
            echo -e "\n${CYAN}[*] Processing results...${NC}"
            sort -t . -k 1,1n -k 2,2n -k 3,3n -k 4,4n -u "$RAW_LOG" > "$OUT_FILE"
            rm -f "$RAW_LOG"
            COUNT=$(wc -l < "$OUT_FILE")
            echo -e "${GREEN}=====================================================${NC}"
            if grep -qE "^(1\.1\.1\.1|8\.8\.8\.8|5\.52\.10\.10)$" "$OUT_FILE"; then
                echo -e "${YELLOW}[★] STATUS: GOLD (No uRPF Filter - Any IP Allowed!)${NC}"
            elif [ "$COUNT" -gt 0 ]; then
                echo -e "${CYAN}[✓] STATUS: SILVER (Subnet Spoofing Allowed)${NC}"
            else
                echo -e "${RED}[✘] STATUS: LOCKED (Strict uRPF Enabled)${NC}"
            fi
            echo -e "${GREEN}[+] Total Valid Spoof IPs: $COUNT${NC}"
            echo -e "${GREEN}[+] Saved to: $OUT_FILE${NC}"
            echo -e "${GREEN}=====================================================${NC}"
            cat "$OUT_FILE"
            exit 0
        ' INT

        tcpdump -l -n -i "$IFACE" "udp dst port $PORT" 2>/dev/null | \
        awk -W interactive '/IP / {split($3, a, "."); print a[1]"."a[2]"."a[3]"."a[4]}' | \
        tee -a "$RAW_LOG"
        ;;

    2)
        read -p "Enter Foreign Server IP: " DEST_IP
        if [[ -z "$DEST_IP" ]]; then
            echo -e "${RED}[!] Foreign Server IP is required.${NC}"
            exit 1
        fi
        read -p "Enter Target UDP Port [Default: 19999]: " DEST_PORT
        DEST_PORT=${DEST_PORT:-19999}

        if ! command -v hping3 >/dev/null 2>&1; then
            echo -e "${YELLOW}[*] Installing hping3...${NC}"
            apt-get update -qq && apt-get install -y -qq hping3
        fi

        MY_IP=$(ip route get 8.8.
