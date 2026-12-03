#!/bin/bash

# Install shortcut 'sipcheck' if running via curl/bash
if [[ "$0" != "/usr/local/bin/sipcheck" ]] && [[ -f "$0" || "$0" == /dev/fd/* ]]; then
    curl -Ls https://raw.githubusercontent.com/cidrflow/SpoofIPChecker/main/sipcheck.sh -o /usr/local/bin/sipcheck 2>/dev/null
    chmod +x /usr/local/bin/sipcheck 2>/dev/null
fi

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
echo -e "${CYAN}          SpoofIPChecker - uRPF & IP Scanner         ${NC}"
echo -e "${CYAN}           github.com/cidrflow/SpoofIPChecker        ${NC}"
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

        echo -e "\n${GREEN}[+] Listening on interface $IFACE (UDP port $PORT)...${NC}"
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

        MY_IP=$(ip route get 8.8.8.8 | awk '/src/ {print $7; exit}')
        SUBNET=$(echo "$MY_IP" | cut -d. -f1-3)

        echo -e "\n${CYAN}=====================================================${NC}"
        echo -e "Local Server IP : ${GREEN}$MY_IP${NC}"
        echo -e "Scanning Range  : ${GREEN}${SUBNET}.1 - ${SUBNET}.254${NC}"
        echo -e "Target Server   : ${GREEN}$DEST_IP:$DEST_PORT${NC}"
        echo -e "${CYAN}=====================================================${NC}"

        echo -e "${YELLOW}[*] Testing external IP spoofing (uRPF check)...${NC}"
        for EXT in 1.1.1.1 8.8.8.8 5.52.10.10; do
            timeout 0.2 hping3 -n -2 -c 1 -p "$DEST_PORT" -a "$EXT" "$DEST_IP" >/dev/null 2>&1 &
        done
        wait

        for ROUND in 1 2; do
            echo -e "${YELLOW}[*] Scanning local /24 subnet (Round $ROUND/2)...${NC}"
            for i in $(seq 1 254); do
                SRC="${SUBNET}.${i}"
                [ "$SRC" == "$MY_IP" ] && continue
                timeout 0.2 hping3 -n -2 -c 1 -p "$DEST_PORT" -a "$SRC" "$DEST_IP" >/dev/null 2>&1 &
                sleep 0.008
            done
            wait
        done

        echo -e "\n${GREEN}[✓] Scan completed in ~4 seconds!${NC}"
        echo -e "${YELLOW}[!] Go to your Foreign Server terminal and press Ctrl+C to view the list.${NC}"
        ;;

    0)
        exit 0
        ;;

    *)
        echo -e "${RED}[!] Invalid option.${NC}"
        exit 1
        ;;
esac
