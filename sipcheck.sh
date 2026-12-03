#!/bin/bash

# ==============================================================================
#  SpoofIPChecker v0.0.4 - Symmetric Single-Port uRPF & IP Spoofing Scanner
#  Repository: github.com/cidrflow/SpoofIPChecker
# ==============================================================================

VERSION="0.0.4"
INSTALL_PATH="/usr/local/bin/sipcheck"
REPO_URL="https://raw.githubusercontent.com/cidrflow/SpoofIPChecker/main/sipcheck.sh"

# Self-install only if not already installed locally
if [[ "$0" != "$INSTALL_PATH" ]] && [[ ! -f "$INSTALL_PATH" ]]; then
    if [[ -f "$0" ]]; then
        cp "$0" "$INSTALL_PATH" 2>/dev/null
    else
        curl -fsSL --connect-timeout 3 "$REPO_URL" -o "$INSTALL_PATH" 2>/dev/null
    fi
    chmod +x "$INSTALL_PATH" 2>/dev/null
fi

# Colors & Styling
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
CYAN='\033[0;36m'
WHITE='\033[1;37m'
GRAY='\033[0;90m'
BOLD='\033[1m'
NC='\033[0m'

if [[ $EUID -ne 0 ]]; then
   echo -e "${RED}[✘] Error: This tool requires root privileges (sudo -i).${NC}"
   exit 1
fi

if ! command -v python3 >/dev/null 2>&1; then
    echo -e "${RED}[✘] Error: python3 is required but not installed.${NC}"
    exit 1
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
    echo -e "${CYAN}╔══════════════════════════════════════════════════════════════╗${NC}"
    echo -e "${CYAN}║${WHITE}${BOLD}            SpoofIPChecker v${VERSION}  |  CIDRFLOW               ${CYAN}║${NC}"
    echo -e "${CYAN}║${GRAY}      Offline uRPF Analyzer & Subnet IP Spoofing Scanner      ${CYAN}║${NC}"
    echo -e "${CYAN}╚══════════════════════════════════════════════════════════════╝${NC}"
    get_network_info
    if systemctl is-active --quiet sipcheck-reflector.service 2>/dev/null; then
        SVC_STATUS="${GREEN}Reflector Active${NC}"
    else
        SVC_STATUS="${YELLOW}Offline Ready${NC}"
    fi
    echo -e " ${GRAY}Interface:${NC} ${WHITE}${IFACE:-N/A}${NC}   ${GRAY}Local IP:${NC} ${GREEN}${MY_IP:-Unknown}${NC}   ${GRAY}Status:${NC} ${SVC_STATUS}"
    echo -e "${CYAN}────────────────────────────────────────────────────────────────${NC}"
}

setup_foreign_server() {
    read -p "Enter UDP listening port [Default: 19999]: " PORT
    PORT=${PORT:-19999}

    echo -e "\n${YELLOW}[*] Configuring Foreign Server Auto-Reflector on UDP port $PORT...${NC}"

    if command -v ufw >/dev/null 2>&1 && ufw status | grep -q "Status: active"; then
        ufw allow "${PORT}/udp" >/dev/null 2>&1
        echo -e "${GREEN}[✓] UFW rule added for UDP port $PORT.${NC}"
    fi
    if command -v iptables >/dev/null 2>&1; then
        iptables -C INPUT -p udp --dport "$PORT" -j ACCEPT 2>/dev/null || \
        iptables -I INPUT -p udp --dport "$PORT" -j ACCEPT 2>/dev/null
        echo -e "${GREEN}[✓] iptables rule verified for UDP port $PORT.${NC}"
    fi

    cat << 'PYEOF' > /usr/local/bin/sipcheck-reflector.py
import socket, signal, sys

port = int(sys.argv[1]) if len(sys.argv) > 1 else 19999
signal.signal(signal.SIGINT, lambda s, f: sys.exit(0))
signal.signal(signal.SIGTERM, lambda s, f: sys.exit(0))

sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
sock.bind(('0.0.0.0', port))

while True:
    try:
        data, addr = sock.recvfrom(1024)
        if data.startswith(b'SIP:'):
            parts = data.decode(errors='ignore').split(':')
            if len(parts) == 4:
                spoof_ip, iran_ip, reply_port = parts[1], parts[2], int(parts[3])
                sock.sendto(f'OK:{spoof_ip}'.encode(), (iran_ip, reply_port))
    except Exception:
        pass
PYEOF

    cat <<EOF > /etc/systemd/system/sipcheck-reflector.service
[Unit]
Description=SpoofIPChecker v${VERSION} Auto-Reflector Service
After=network.target

[Service]
Type=simple
ExecStart=/usr/bin/python3 /usr/local/bin/sipcheck-reflector.py ${PORT}
Restart=always
RestartSec=2

[Install]
WantedBy=multi-user.target
EOF

    systemctl daemon-reload
    systemctl enable --now sipcheck-reflector.service >/dev/null 2>&1
    systemctl restart sipcheck-reflector.service >/dev/null 2>&1

    if systemctl is-active --quiet sipcheck-reflector.service; then
        echo -e "${GREEN}[✓] Background Reflector Service is ACTIVE and running!${NC}"
        echo -e "\n${CYAN}┌──────────────────────────────────────────────────────────────┐${NC}"
        echo -e "${CYAN}│${NC} ${WHITE}Foreign Server Ready!${NC}                                        ${CYAN}│${NC}"
        echo -e "${CYAN}│${NC} ${GRAY}IP Address:${NC} ${GREEN}${MY_IP}${NC}   ${GRAY}UDP Port:${NC} ${GREEN}${PORT}${NC}                     ${CYAN}│${NC}"
        echo -e "${CYAN}│${NC} ${GRAY}Persistence:${NC} ${WHITE}Auto-starts on reboot (No SSH needed)${NC}           ${CYAN}│${NC}"
        echo -e "${CYAN}└──────────────────────────────────────────────────────────────┘${NC}\n"
    else
        echo -e "${RED}[✘] Failed to start reflector service. Check: journalctl -u sipcheck-reflector${NC}\n"
    fi
}

run_scanner() {
    read -p "Enter Foreign Server IP: " DEST_IP
    if [[ -z "$DEST_IP" ]]; then
        echo -e "${RED}[✘] Foreign Server IP is required.${NC}"
        return
    fi
    read -p "Enter Target UDP Port [Default: 19999]: " DEST_PORT
    DEST_PORT=${DEST_PORT:-19999}
    read -p "Enter Target /24 Subnet to Scan (e.g. 1.2.3.0/24): " CUSTOM_SUBNET
    if [[ -n "$CUSTOM_SUBNET" ]]; then
        SCAN_SUBNET=$(echo "$CUSTOM_SUBNET" | cut -d. -f1-3)
    else
        SCAN_SUBNET="$SUBNET"
    fi

    OUT_TXT="/root/valid_spoof_ips.txt"
    OUT_CSV="/root/valid_spoof_ips_inline.txt"

    echo -e "\n${CYAN}┌──────────────────────────────────────────────────────────────┐${NC}"
    echo -e "${CYAN}│${NC} ${WHITE}Source IP :${NC} ${GREEN}$MY_IP${NC}"
    echo -e "${CYAN}│${NC} ${WHITE}Scan Range:${NC} ${GREEN}${SCAN_SUBNET}.1 - ${SCAN_SUBNET}.254${NC}"
    echo -e "${CYAN}│${NC} ${WHITE}Target    :${NC} ${GREEN}$DEST_IP:$DEST_PORT (Symmetric Single-Port)${NC}"
    echo -e "${CYAN}└──────────────────────────────────────────────────────────────┘${NC}\n"

    python3 - "$DEST_IP" "$DEST_PORT" "$MY_IP" "$SCAN_SUBNET" "$OUT_TXT" "$OUT_CSV" << 'EOF'
import socket, struct, time, threading, sys

dest_ip = sys.argv[1]
dest_port = int(sys.argv[2])
my_ip = sys.argv[3]
subnet = sys.argv[4]
out_txt = sys.argv[5]
out_csv = sys.argv[6]

valid_ips = set()
done = False

rx = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
rx.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
rx.bind(('0.0.0.0', 0))
local_port = rx.getsockname()[1]

sys.stdout.write('\033[0;90m[*] Verifying connection to Foreign Reflector... \033[0m')
sys.stdout.flush()
rx.settimeout(2.5)
connected = False
for _ in range(2):
    try:
        rx.sendto(f'SIP:HANDSHAKE:{my_ip}:{local_port}'.encode(), (dest_ip, dest_port))
        data, _ = rx.recvfrom(1024)
        if data == b'OK:HANDSHAKE':
            connected = True
            break
    except socket.timeout:
        pass

if not connected:
    print('\033[0;31mFAILED!\033[0m')
    print(f'\n\033[0;31m[✘] Cannot reach Foreign Reflector at {dest_ip}:{dest_port}!\033[0m')
    print('\033[1;33m[!] Checklist to fix:\033[0m')
    print(f'    1. Run sipcheck on {dest_ip} and select Option 1 with port {dest_port}.')
    print(f'    2. Allow UDP port {dest_port} in Foreign Server cloud panel.')
    rx.close()
    sys.exit(1)

print('\033[0;32mCONNECTED!\033[0m\n')

def checksum(msg):
    s = 0
    for i in range(0, len(msg), 2):
        w = (msg[i] << 8) + (msg[i+1] if i+1 < len(msg) else 0)
        s += w
    s = (s >> 16) + (s & 0xffff)
    s += (s >> 16)
    return ~s & 0xffff

def send_spoof(raw_sock, src_ip):
    try:
        payload = f'SIP:{src_ip}:{my_ip}:{local_port}'.encode()
        udp_len = 8 + len(payload)
        udp_hdr = struct.pack('!HHHH', local_port, dest_port, udp_len, 0)
        ip_ihl_ver = (4 << 4) + 5
        ip_tot_len = 20 + udp_len
        ip_hdr = struct.pack('!BBHHHBBH4s4s', ip_ihl_ver, 0, ip_tot_len, 54321, 0, 64, socket.IPPROTO_UDP, 0, socket.inet_aton(src_ip), socket.inet_aton(dest_ip))
        ip_chk = checksum(ip_hdr)
        ip_hdr = struct.pack('!BBHHHBBH4s4s', ip_ihl_ver, 0, ip_tot_len, 54321, 0, 64, socket.IPPROTO_UDP, ip_chk, socket.inet_aton(src_ip), socket.inet_aton(dest_ip))
        raw_sock.sendto(ip_hdr + udp_hdr + payload, (dest_ip, 0))
    except Exception:
        pass

def listener():
    rx.settimeout(0.3)
    while not done:
        try:
            data, _ = rx.recvfrom(1024)
            if data.startswith(b'OK:'):
                ip_val = data.decode(errors='ignore').split(':')[1]
                if ip_val != 'HANDSHAKE':
                    valid_ips.add(ip_val)
        except socket.timeout:
            pass
    rx.close()

t = threading.Thread(target=listener, daemon=True)
t.start()

try:
    raw = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW)
    raw.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
except PermissionError:
    print('\033[0;31m[✘] Raw socket permission denied.\033[0m')
    sys.exit(1)

print('\033[1;33m[1/3] Probing uRPF boundaries (Global & National IPs)...\033[0m')
probes = ['1.1.1.1', '8.8.8.8', '2.144.10.10', '5.52.10.10']
for p in probes:
    send_spoof(raw, p)
    time.sleep(0.01)

for rnd in (1, 2):
    print(f'\033[1;33m[{rnd+1}/3] Sweeping {subnet}.0/24 subnet (Pass {rnd}/2)...\033[0m')
    for i in range(1, 255):
        src = f'{subnet}.{i}'
        if src == my_ip:
            continue
        send_spoof(raw, src)
        if i % 25 == 0 or i == 254:
            pct = int((i / 254) * 100)
            bar = '█' * (pct // 5) + '░' * (20 - (pct // 5))
            sys.stdout.write(f'\r      \033[0;36m[{bar}] {pct}%\033[0m  Found: \033[0;32m{len(valid_ips)}\033[0m')
            sys.stdout.flush()
        time.sleep(0.004)
    print()

print('\033[0;90m[*] Collecting delayed packets (1.5s)...\033[0m')
time.sleep(1.5)
done = True
t.join(timeout=1)
raw.close()

sorted_ips = sorted(valid_ips, key=lambda ip: list(map(int, ip.split('.'))))
with open(out_txt, 'w') as f:
    for ip in sorted_ips:
        f.write(ip + '\n')

with open(out_csv, 'w') as f:
    f.write(','.join(sorted_ips) + '\n')

print('\n\033[0;32m╔══════════════════════════════════════════════════════════════╗\033[0m')
if any(x in valid_ips for x in ['1.1.1.1', '8.8.8.8']):
    print('\033[0;32m║\033[0m \033[1;33m[★] STATUS: GOLD   (No uRPF - Full Arbitrary IP Spoofing!)   \033[0;32m║\033[0m')
elif any(x in valid_ips for x in ['2.144.10.10', '5.52.10.10']):
    print('\033[0;32m║\033[0m \033[1;36m[◈] STATUS: NATIONAL (Iran-Wide Spoofing Allowed!)          \033[0;32m║\033[0m')
elif len(sorted_ips) > 0:
    print('\033[0;32m║\033[0m \033[0;36m[✓] STATUS: SILVER (Local /24 Subnet Spoofing Allowed)      \033[0;32m║\033[0m')
else:
    print('\033[0;32m║\033[0m \033[0;31m[✘] STATUS: LOCKED (Strict uRPF Enabled on Datacenter)      \033[0;32m║\033[0m')
print('\033[0;32m╚══════════════════════════════════════════════════════════════╝\033[0m')

print(f' \033[1;37mValid Spoof IPs Found:\033[0m \033[0;32m{len(sorted_ips)}\033[0m')
print(f' \033[1;37mLine-by-Line File   :\033[0m \033[0;36m{out_txt}\033[0m')
print(f' \033[1;37mComma-Separated File:\033[0m \033[0;36m{out_csv}\033[0m')
print('\033[0;36m────────────────────────────────────────────────────────────────\033[0m')

if sorted_ips:
    for idx in range(0, len(sorted_ips), 4):
        row = sorted_ips[idx:idx+4]
        print('  ' + ''.join(f'\033[0;32m{ip:<18}\033[0m' for ip in row))
    print('\033[0;36m────────────────────────────────────────────────────────────────\033[0m')
    print('\033[0;90m[Tip] Copy-paste ready string:\033[0m')
    joined_ips = ','.join(sorted_ips[:15])
    suffix = ' ...' if len(sorted_ips) > 15 else ''
    print(f'\033[1;37m{joined_ips}\033[0m{suffix}')
EOF
}

uninstall_tool() {
    read -p "Are you sure you want to remove SpoofIPChecker & its service? [y/N]: " CONFIRM
    if [[ "$CONFIRM" =~ ^[Yy]$ ]]; then
        systemctl disable --now sipcheck-reflector.service 2>/dev/null
        rm -f /usr/local/bin/sipcheck /usr/local/bin/sipcheck-reflector.py /etc/systemd/system/sipcheck-reflector.service
        systemctl daemon-reload 2>/dev/null
        echo -e "${GREEN}[✓] SpoofIPChecker and background service completely removed.${NC}"
        exit 0
    fi
}

while true; do
    print_banner
    echo -e "  ${GREEN}1)${NC} ${WHITE}Foreign Server${NC}  ${GRAY}- Auto-Setup Firewall & Permanent Reflector${NC}"
    echo -e "  ${CYAN}2)${NC} ${WHITE}Iran Server${NC}     ${GRAY}- Run Auto-Scanner & Export Clean IPs${NC}"
    echo -e "  ${YELLOW}3)${NC} ${WHITE}Update Tool${NC}     ${GRAY}- Pull Latest Version from GitHub${NC}"
    echo -e "  ${RED}4)${NC} ${WHITE}Uninstall${NC}       ${GRAY}- Stop Service & Remove Tool${NC}"
    echo -e "  ${GRAY}0)${NC} ${WHITE}Exit${NC}"
    echo -e "${CYAN}────────────────────────────────────────────────────────────────${NC}"
    read -p " Select an option [0-4]: " CHOICE

    case $CHOICE in
        1)
            setup_foreign_server
            read -p "Press Enter to return to menu..."
            ;;
        2)
            run_scanner
            echo ""
            read -p "Press Enter to return to menu..."
            ;;
        3)
            echo -e "${YELLOW}[*] Updating from GitHub (Current: v${VERSION})...${NC}"
            if curl -fsSL --connect-timeout 5 "${REPO_URL}?t=$(date +%s)" -o "$INSTALL_PATH"; then
                chmod +x "$INSTALL_PATH"
                NEW_VER=$(grep -m1 '^VERSION=' "$INSTALL_PATH" | cut -d'"' -f2)
                echo -e "${GREEN}[✓] Updated successfully to v${NEW_VER:-latest}! Restarting...${NC}"
                sleep 1
                exec "$INSTALL_PATH"
            else
                echo -e "${RED}[✘] Update failed (No international internet access). Using local offline version.${NC}"
                sleep 2
            fi
            ;;
        4)
            uninstall_tool
            ;;
        0)
            echo -e "${GRAY}Exiting SpoofIPChecker v${VERSION}.${NC}"
            exit 0
            ;;
        *)
            echo -e "${RED}[!] Invalid choice.${NC}"
            sleep 1
            ;;
    esac
done
