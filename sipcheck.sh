#!/bin/bash

# ==============================================================================
#  SpoofIPChecker v0.0.6 - Symmetric Single-Port uRPF & IP Spoofing Scanner
#  Repository: github.com/cidrflow/SpoofIPChecker
# ==============================================================================

VERSION="0.0.6"
APP_DIR="/root/SpoofIPChecker"
SCRIPT_PATH="${APP_DIR}/sipcheck.sh"
BIN_LINK="/usr/local/bin/sipcheck"
REFLECTOR_PATH="${APP_DIR}/sipcheck-reflector.py"
PROFILES_FILE="${APP_DIR}/profiles.json"
REPO_URL="https://raw.githubusercontent.com/cidrflow/SpoofIPChecker/main/sipcheck.sh"

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
CYAN='\033[0;36m'
WHITE='\033[1;37m'
GRAY='\033[0;90m'
BOLD='\033[1m'
NC='\033[0m'

print_ascii_logo() {
    echo -e "${CYAN}${BOLD}"
    cat << "EOF"
 ███████╗██╗██████╗  ██████╗██╗  ██╗███████╗ ██████╗██╗  ██╗
 ██╔════╝██║██╔══██╗██╔════╝██║  ██║██╔════╝██╔════╝██║ ██╔╝
 ███████╗██║██████╔╝██║     ███████║█████╗  ██║     █████╔╝ 
 ╚════██║██║██╔═══╝ ██║     ██╔══██║██╔══╝  ██║     ██╔═██╗ 
 ███████║██║██║     ╚██████╗██║  ██║███████╗╚██████╗██║  ██╗
 ╚══════╝╚═╝╚═╝      ╚═════╝╚═╝  ╚═╝╚══════╝ ╚═════╝╚═╝  ╚═╝
EOF
    echo -e "${NC}"
}

if [[ $EUID -ne 0 ]]; then
   echo -e "${RED}[✘] Error: This tool requires root privileges (sudo -i).${NC}"
   exit 1
fi

if ! command -v python3 >/dev/null 2>&1; then
    echo -e "${RED}[✘] Error: python3 is required but not installed.${NC}"
    exit 1
fi

mkdir -p "$APP_DIR"

# Install into dedicated directory & create global command symlink
if [[ "$0" != "$SCRIPT_PATH" && "$0" != "$BIN_LINK" ]] \vert{}\vert{} [[ ! -f "$SCRIPT_PATH" ]]; then
    if [[ -f "$0" && "$0" != /dev/fd/* ]]; then
        cp "$0" "$SCRIPT_PATH" 2>/dev/null
    else
        curl -fsSL --connect-timeout 5 "${REPO_URL}?t=$(date +\%s)" -o "$SCRIPT_PATH" 2>/dev/null
    fi
    chmod +x "$SCRIPT_PATH" 2>/dev/null
    ln -sf "$SCRIPT_PATH" "$BIN_LINK" 2>/dev/null
    clear
    print_ascii_logo
    echo -e "${GREEN}[✓] SpoofIPChecker v${VERSION} installed in ${WHITE}${BOLD}${APP_DIR}${NC}"
    echo -e "${YELLOW}[i] Anytime you exit, just type '${WHITE}${BOLD}sipcheck${NC}${YELLOW}' in terminal to return to this menu.${NC}\n"
    sleep 2
fi

get_network_info() {
    IFACE=$(ip -4 route show default | awk '{print $5; exit}')
    if [[ -z "$IFACE" ]]; then
        IFACE=$(ip -o -4 addr show up scope global | awk '{print $2; exit}')
    fi
    MY_IP=$(ip -o -4 addr show dev "$IFACE" 2>/dev/null | awk '{print $4}' | cut -d/ -f1 | head -n1)
    SUBNET=$(echo "$MY_IP" | cut -d. -f1-3)
}

print_banner() {
    clear
    print_ascii_logo
    echo -e " ${WHITE}${BOLD}SpoofIPChecker v${VERSION}${NC} ${GRAY}\vert{}${NC} ${CYAN}github.com/cidrflow/SpoofIPChecker${NC}"
    get_network_info
    if systemctl is-active --quiet sipcheck-reflector.socket 2>/dev/null; then
        SVC_STATUS="${GREEN}Reflector Armed (0\% Idle)${NC}"
    elif systemctl is-active --quiet sipcheck-reflector.service 2>/dev/null; then
        SVC_STATUS="${GREEN}Reflector Armed (0\% Idle)${NC}"
    else
        SVC_STATUS="${YELLOW}Offline Ready${NC}"
    fi
    echo -e " ${GRAY}Interface:${NC}${WHITE}${IFACE:-N/A}${NC}   ${GRAY}Local IP:${NC} ${GREEN}${MY_IP:-Unknown}${NC}${GRAY}Status:${NC}${SVC_STATUS}"
    echo -e " ${GRAY}Directory:${NC} ${WHITE}${APP_DIR}${NC}${GRAY}Command:${NC}${WHITE}${BOLD}sipcheck${NC}"
    echo -e "${CYAN}────────────────────────────────────────────────────────────────${NC}"
}

setup_foreign_server() {
    read -p "Enter UDP listening port [Default: 19999]: " PORT
    PORT=${PORT:-19999}
    read -p "Set Secret Security Token (Optional, press Enter for none): " SECRET_TOKEN
    SECRET_TOKEN=${SECRET_TOKEN:-NONE}

    echo -e "\n${YELLOW}[*] Configuring Zero-Idle On-Demand Reflector on UDP port $PORT...${NC}"

    systemctl disable --now sipcheck-reflector.service sipcheck-reflector.socket >/dev/null 2>&1
    rm -f /usr/local/bin/sipcheck-reflector.py 2>/dev/null

    if command -v ufw >/dev/null 2>&1 && ufw status | grep -q "Status: active"; then
        ufw allow "${PORT}/udp" >/dev/null 2>&1
        echo -e "${GREEN}[✓] UFW rule added for UDP port $PORT.${NC}"
    fi
    if command -v iptables >/dev/null 2>&1; then
        if ! iptables -C INPUT -p udp --dport "$PORT" -j ACCEPT 2>/dev/null; then
            iptables -I INPUT -p udp --dport "$PORT" -j ACCEPT 2>/dev/null
        fi
        echo -e "${GREEN}[✓] iptables rule verified for UDP port $PORT.${NC}"
    fi

    cat << 'PYEOF' > "$REFLECTOR_PATH"
import os, socket, signal, sys

port = int(sys.argv[1]) if len(sys.argv) > 1 else 19999
expected_token = sys.argv[2] if len(sys.argv) > 2 else "NONE"

signal.signal(signal.SIGINT, lambda s, f: sys.exit(0))
signal.signal(signal.SIGTERM, lambda s, f: sys.exit(0))

if os.environ.get('LISTEN_FDS') == '1':
    sock = socket.socket(fileno=3)
else:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(('0.0.0.0', port))

sock.settimeout(30.0)

while True:
    try:
        data, addr = sock.recvfrom(1024)
        if data.startswith(b'SIP:'):
            parts = data.decode(errors='ignore').split(':')
            if len(parts) >= 5:
                token, spoof_ip, iran_ip, reply_port = parts[1], parts[2], parts[3], int(parts[4])
                if expected_token != "NONE" and token != expected_token:
                    continue
                seq = f":{parts[5]}" if len(parts) >= 6 else ""
                sock.sendto(f'OK:{spoof_ip}{seq}'.encode(), (iran_ip, reply_port))
    except socket.timeout:
        if os.environ.get('LISTEN_FDS') == '1':
            sys.exit(0)
    except Exception:
        pass
PYEOF

    cat <<EOF > /etc/systemd/system/sipcheck-reflector.socket
[Unit]
Description=SpoofIPChecker v${VERSION} On-Demand UDP Socket

[Socket]
ListenDatagram=0.0.0.0:${PORT}

[Install]
WantedBy=sockets.target
EOF

    cat <<EOF > /etc/systemd/system/sipcheck-reflector.service
[Unit]
Description=SpoofIPChecker v${VERSION} On-Demand Auto-Reflector
Requires=sipcheck-reflector.socket

[Service]
Type=simple
WorkingDirectory=${APP_DIR}
ExecStart=/usr/bin/python3 ${REFLECTOR_PATH} ${PORT}${SECRET_TOKEN}
StandardInput=socket
EOF

    systemctl daemon-reload
    systemctl enable --now sipcheck-reflector.socket >/dev/null 2>&1

    if systemctl is-active --quiet sipcheck-reflector.socket; then
        echo -e "${GREEN}[✓] Zero-Idle On-Demand Reflector is ARMED!${NC}"
        echo -e "\n${CYAN}┌──────────────────────────────────────────────────────────────┐${NC}"
        echo -e "${CYAN}│${NC} ${WHITE}Foreign Server Ready (Zero-Resource Idle Mode)${NC}               ${CYAN}│${NC}"
        echo -e "${CYAN}│${NC} ${GRAY}IP Address:${NC} ${GREEN}${MY_IP}${NC}${GRAY}UDP Port:${NC}${GREEN}${PORT}${NC}                     ${CYAN}│${NC}"
        echo -e "${CYAN}│${NC}${GRAY}Auth Token:${NC}${YELLOW}${SECRET_TOKEN}${NC}   ${GRAY}Idle Usage:${NC} ${WHITE}0\% CPU / 0MB RAM${NC}        ${CYAN}│${NC}"
        echo -e "${CYAN}└──────────────────────────────────────────────────────────────┘${NC}\n"
    else
        echo -e "${RED}[✘] Failed to arm reflector socket. Check: journalctl -u sipcheck-reflector.socket${NC}\n"
    fi
}

select_or_enter_profile() {
    DEST_IP=""
    DEST_PORT="19999"
    SECRET_TOKEN="NONE"

    if [[ -f "$PROFILES_FILE" ]]; then
        PROFILE_LIST=$(python3 -c "
import json
try:
    with open('$PROFILES_FILE') as f:
        data = json.load(f)
    for i, p in enumerate(data, 1):
        print(f\"{i}|{p['ip']}|{p['port']}|{p.get('token','NONE')}\")
except Exception:
    pass
")
        if [[ -n "$PROFILE_LIST" ]]; then
            echo -e "${CYAN}[i] Saved Foreign Servers:${NC}"
            while IFS='|' read -r idx p_ip p_port p_tok; do
                echo -e "    ${GREEN}${idx})${NC}${WHITE}${p_ip}:${p_port}${NC}${GRAY}(Token: ${p_tok})${NC}"
            done <<< "$PROFILE_LIST"
            echo -e "    ${YELLOW}N)${NC} ${WHITE}Enter a new server${NC}"
            read -p "Select profile number or 'N' [Default: 1]: " PROF_CHOICE
            PROF_CHOICE=${PROF_CHOICE:-1}

            if [[ "$PROF_CHOICE" =~ ^[0-9]+$ ]]; then
                SELECTED=$(echo "$PROFILE_LIST" \vert{} awk -F'\vert{}' -v id="$PROF_CHOICE" '$1==id {print $0}')
                if [[ -n "$SELECTED" ]]; then
                    DEST_IP=$(echo "$SELECTED" | cut -d'|' -f2)
                    DEST_PORT=$(echo "$SELECTED" | cut -d'|' -f3)
                    SECRET_TOKEN=$(echo "$SELECTED" | cut -d'|' -f4)
                    return
                fi
            fi
        fi
    fi

    read -p "Enter Foreign Server IP: " DEST_IP
    if [[ -z "$DEST_IP" ]]; then
        return
    fi
    read -p "Enter Target UDP Port [Default: 19999]: " INPUT_PORT
    DEST_PORT=${INPUT_PORT:-19999}
    read -p "Enter Secret Security Token [Default: NONE]: " INPUT_TOKEN
    SECRET_TOKEN=${INPUT_TOKEN:-NONE}

    python3 - "$PRO
