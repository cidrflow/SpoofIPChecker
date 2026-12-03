#!/bin/bash

# ==============================================================================
#  SpoofIPChecker v0.2.6 - Scanner, Watchdog & Asymmetric ICMP-Type0 Tunnel
#  Repository: github.com/cidrflow/SpoofIPChecker
# ==============================================================================

VERSION="0.2.6"
APP_DIR="/root/SpoofIPChecker"
SCRIPT_PATH="${APP_DIR}/sipcheck.sh"
BIN_LINK="/usr/local/bin/sipcheck"
REFLECTOR_PATH="${APP_DIR}/sipcheck-reflector.py"
WATCHDOG_PATH="${APP_DIR}/sipcheck-watchdog.py"
TUNNEL_ENGINE_PATH="${APP_DIR}/sipcheck-tunnel.py"
TUNNEL_APPLY_PATH="${APP_DIR}/apply-tunnel.sh"
PROFILES_FILE="${APP_DIR}/profiles.json"
LATEST_REPORT="${APP_DIR}/latest_report.txt"
STATE_FILE="${APP_DIR}/.watchdog_state.json"
TUNNEL_CONF="${APP_DIR}/tunnel.conf"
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

NEED_INSTALL="0"
if [[ "$0" != "$SCRIPT_PATH" && "$0" != "$BIN_LINK" ]]; then
    NEED_INSTALL="1"
fi
if [[ ! -f "$SCRIPT_PATH" ]]; then
    NEED_INSTALL="1"
fi

if [[ "$NEED_INSTALL" == "1" ]]; then
    if [[ -f "$0" && "$0" != /dev/fd/* ]]; then
        cp "$0" "$SCRIPT_PATH" 2>/dev/null
    else
        curl -fsSL --connect-timeout 5 "${REPO_URL}?t=$(date +%s)" -o "$SCRIPT_PATH" 2>/dev/null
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
    echo -e " ${WHITE}${BOLD}SpoofIPChecker v${VERSION}${NC} ${GRAY}|${NC} ${CYAN}Scanner, Watchdog & Asymmetric ICMP Tunnel${NC}"
    get_network_info
    if systemctl is-active --quiet sipcheck-reflector.service 2>/dev/null; then
        SVC_STATUS="${GREEN}Reflector Armed${NC}"
    elif systemctl is-active --quiet sipcheck-tunnel.service 2>/dev/null; then
        SVC_STATUS="${GREEN}Asymmetric ICMP Tunnel Active${NC}"
    elif systemctl is-active --quiet sipcheck-watchdog.timer 2>/dev/null; then
        SVC_STATUS="${GREEN}Watchdog Active${NC}"
    else
        SVC_STATUS="${YELLOW}Ready${NC}"
    fi
    echo -e " ${GRAY}Interface:${NC} ${WHITE}${IFACE:-N/A}${NC}   ${GRAY}Local IP:${NC} ${GREEN}${MY_IP:-Unknown}${NC}   ${GRAY}Status:${NC} ${SVC_STATUS}"
    echo -e " ${GRAY}Directory:${NC} ${WHITE}${APP_DIR}${NC}   ${GRAY}Command:${NC} ${WHITE}${BOLD}sipcheck${NC}"
    echo -e "${CYAN}────────────────────────────────────────────────────────────────${NC}"
}

build_tunnel_script() {
    cat << 'PYTUN' > "$TUNNEL_ENGINE_PATH"
import os, sys, fcntl, struct, socket, threading, json, random, time, signal, ipaddress

APP_DIR = "/root/SpoofIPChecker"
STATE_FILE = os.path.join(APP_DIR, ".watchdog_state.json")
STATS_FILE = os.path.join(APP_DIR, ".tunnel_stats.json")

TUNSETIFF = 0x400454ca
IFF_TUN   = 0x0001
IFF_NO_PI = 0x1000

role = sys.argv[1]
tun_id = int(sys.argv[2])

running = True
signal.signal(signal.SIGINT, lambda s, f: globals().update(running=False))
signal.signal(signal.SIGTERM, lambda s, f: globals().update(running=False))

tun_fd = os.open("/dev/net/tun", os.O_RDWR)
ifr = struct.pack('16sH', b'sip-tun', IFF_TUN | IFF_NO_PI)
fcntl.ioctl(tun_fd, TUNSETIFF, ifr)

def checksum(msg):
    if len(msg) % 2 == 1:
        msg += b'\x00'
    s = 0
    for i in range(0, len(msg), 2):
        w = (msg[i] << 8) + msg[i+1]
        s += w
    s = (s >> 16) + (s & 0xffff)
    s += (s >> 16)
    return ~s & 0xffff

def build_icmp_pkt(src_ip, dst_ip_bytes, payload, seq_num):
    src_addr = socket.inet_aton(src_ip)
    # ICMP Type 0, Code 0 (Echo Reply - matches IPX ICMP profile)
    icmp_hdr = struct.pack('!BBHHH', 0, 0, 0, tun_id, seq_num & 0xffff)
    icmp_chk = checksum(icmp_hdr + payload)
    icmp_hdr = struct.pack('!BBHHH', 0, 0, icmp_chk, tun_id, seq_num & 0xffff)
    l4_data = icmp_hdr + payload
    ip_tot_len = 20 + len(l4_data)
    ip_hdr = struct.pack('!BBHHHBBH4s4s', (4 << 4) + 5, 0, ip_tot_len, random.randint(1, 65535), 0, 64, socket.IPPROTO_ICMP, 0, src_addr, dst_ip_bytes)
    ip_chk = checksum(ip_hdr)
    ip_hdr = struct.pack('!BBHHHBBH4s4s', (4 << 4) + 5, 0, ip_tot_len, random.randint(1, 65535), 0, 64, socket.IPPROTO_ICMP, ip_chk, src_addr, dst_ip_bytes)
    return ip_hdr + l4_data

if role == "IRAN":
    foreign_ip = sys.argv[3]
    dst_addr = socket.inet_aton(foreign_ip)

    raw_sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW)
    raw_sock.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)

    icmp_rx = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
    icmp_rx.settimeout(0.5)

    gold_ips = []
    ip_stats = {}
    last_reload = 0

    def reload_gold():
        global gold_ips, last_reload
        if time.time() - last_reload < 5:
            return
        last_reload = time.time()
        try:
            with open(STATE_FILE) as f:
                loaded = json.load(f).get("gold_ips", [])
            if loaded:
                gold_ips = loaded
                for ip in gold_ips:
                    if ip not in ip_stats:
                        ip_stats[ip] = {"pkts": 0, "bytes": 0}
        except Exception:
            pass

    reload_gold()

    def tx_loop():
        idx = 0
        seq = 1
        while running:
            try:
                pkt = os.read(tun_fd, 2048)
                if not pkt:
                    continue
                reload_gold()
                if not gold_ips:
                    continue
                sip = gold_ips[idx % len(gold_ips)]
                idx += 1
                seq += 1
                enc = b'IPX0' + pkt
                raw_sock.sendto(build_icmp_pkt(sip, dst_addr, enc, seq), (foreign_ip, 0))
                ip_stats[sip]["pkts"] += 1
                ip_stats[sip]["bytes"] += len(pkt)
            except Exception:
                pass

    def rx_loop():
        while running:
            try:
                pkt, addr = icmp_rx.recvfrom(4096)
                if addr[0] != foreign_ip:
                    continue
                ihl = (pkt[0] & 0x0F) * 4
                if len(pkt) > ihl + 12:
                    icmp_type, icmp_code, _, r_id, _ = struct.unpack('!BBHHH', pkt[ihl:ihl+8])
                    if icmp_type == 0 and icmp_code == 0 and r_id == tun_id:
                        body = pkt[ihl+8:]
                        if body.startswith(b'IPX0'):
                            os.write(tun_fd, body[4:])
            except socket.timeout:
                pass
            except Exception:
                pass

    def stats_loop():
        while running:
            time.sleep(2)
            try:
                active_stats = {ip: ip_stats.get(ip, {"pkts": 0, "bytes": 0}) for ip in gold_ips}
                with open(STATS_FILE, 'w') as f:
                    json.dump(active_stats, f)
            except Exception:
                pass

    threading.Thread(target=tx_loop, daemon=True).start()
    threading.Thread(target=rx_loop, daemon=True).start()
    threading.Thread(target=stats_loop, daemon=True).start()

    while running:
        time.sleep(0.5)

elif role == "FOREIGN":
    iran_subnet = ipaddress.ip_network(sys.argv[3], strict=False)
    iran_main_ip = sys.argv[4]
    local_main_ip = sys.argv[5]
    dst_addr = socket.inet_aton(iran_main_ip)

    raw_sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW)
    raw_sock.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)

    icmp_rx = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
    icmp_rx.settimeout(0.5)

    stats = {"rx_pkts": 0, "rx_bytes": 0, "tx_pkts": 0, "tx_bytes": 0}

    def rx_loop():
        while running:
            try:
                pkt, addr = icmp_rx.recvfrom(4096)
                ihl = (pkt[0] & 0x0F) * 4
                if len(pkt) > ihl + 12:
                    icmp_type, icmp_code, _, r_id, _ = struct.unpack('!BBHHH', pkt[ihl:ihl+8])
                    if icmp_type == 0 and icmp_code == 0 and r_id == tun_id:
                        body = pkt[ihl+8:]
                        if body.startswith(b'IPX0'):
                            src_ip_obj = ipaddress.ip_address(addr[0])
                            if src_ip_obj in iran_subnet:
                                inner = body[4:]
                                os.write(tun_fd, inner)
                                stats["rx_pkts"] += 1
                                stats["rx_bytes"] += len(inner)
            except socket.timeout:
                pass
            except Exception:
                pass

    def tx_loop():
        seq = 1
        while running:
            try:
                pkt = os.read(tun_fd, 2048)
                if pkt:
                    seq += 1
                    enc = b'IPX0' + pkt
                    raw_sock.sendto(build_icmp_pkt(local_main_ip, dst_addr, enc, seq), (iran_main_ip, 0))
                    stats["tx_pkts"] += 1
                    stats["tx_bytes"] += len(pkt)
            except Exception:
                pass

    def stats_loop():
        while running:
            time.sleep(2)
            try:
                with open(STATS_FILE, 'w') as f:
                    json.dump(stats, f)
            except Exception:
                pass

    threading.Thread(target=rx_loop, daemon=True).start()
    threading.Thread(target=tx_loop, daemon=True).start()
    threading.Thread(target=stats_loop, daemon=True).start()

    while running:
        time.sleep(0.5)
PYTUN

    cat << 'TEOF' > "$TUNNEL_APPLY_PATH"
#!/bin/bash
APP_DIR="/root/SpoofIPChecker"
TUNNEL_CONF="${APP_DIR}/tunnel.conf"
TUNNEL_ENGINE="${APP_DIR}/sipcheck-tunnel.py"

if [[ ! -f "$TUNNEL_CONF" ]]; then
    exit 0
fi

source "$TUNNEL_CONF"
TUN_ID=${TUN_ID:-4422}

sysctl -w net.ipv4.ip_forward=1 >/dev/null 2>&1
for f in /proc/sys/net/ipv4/conf/*/rp_filter; do
    echo 0 > "$f" 2>/dev/null
done

iptables -t nat -D PREROUTING -j SIPCHECK_PRE 2>/dev/null
iptables -t nat -D POSTROUTING -j SIPCHECK_POST 2>/dev/null
iptables -t nat -F SIPCHECK_PRE 2>/dev/null
iptables -t nat -X SIPCHECK_PRE 2>/dev/null
iptables -t nat -F SIPCHECK_POST 2>/dev/null
iptables -t nat -X SIPCHECK_POST 2>/dev/null

iptables -t nat -N SIPCHECK_PRE
iptables -t nat -N SIPCHECK_POST
iptables -t nat -I PREROUTING 1 -j SIPCHECK_PRE
iptables -t nat -I POSTROUTING 1 -j SIPCHECK_POST

IFACE=$(ip -4 route show default | awk '{print $5; exit}')
LOCAL_MAIN_IP=$(ip -o -4 addr show dev "$IFACE" 2>/dev/null | awk '{print $4}' | cut -d/ -f1 | head -n1)

if [[ "$ROLE" == "IRAN" ]]; then
    if ! iptables -C INPUT -s "$FOREIGN_IP" -p icmp -j ACCEPT 2>/dev/null; then
        iptables -I INPUT -s "$FOREIGN_IP" -p icmp -j ACCEPT 2>/dev/null
    fi
    python3 "$TUNNEL_ENGINE" IRAN "$TUN_ID" "$FOREIGN_IP" &
    ENGINE_PID=$!
    sleep 1
    ip link set sip-tun up mtu 1200
    ip addr add 10.200.200.1/30 dev sip-tun

    IFS=',' read -ra PORTS <<< "$TUNNEL_PORTS"
    for P in "${PORTS[@]}"; do
        P=$(echo "$P" | tr -d ' ')
        [[ -z "$P" ]] && continue
        iptables -t nat -A SIPCHECK_PRE -i "$IFACE" -p tcp --dport "$P" -j DNAT --to-destination "10.200.200.2:${P}"
        iptables -t nat -A SIPCHECK_PRE -i "$IFACE" -p udp --dport "$P" -j DNAT --to-destination "10.200.200.2:${P}"
    done
    iptables -t nat -A SIPCHECK_POST -o sip-tun -s 10.200.200.0/30 -j RETURN
    iptables -t nat -A SIPCHECK_POST -o sip-tun -j MASQUERADE
    wait $ENGINE_PID

elif [[ "$ROLE" == "FOREIGN" ]]; then
    if ! iptables -C INPUT -s "$IRAN_SUBNET" -p icmp -j ACCEPT 2>/dev/null; then
        iptables -I INPUT -s "$IRAN_SUBNET" -p icmp -j ACCEPT 2>/dev/null
    fi
    python3 "$TUNNEL_ENGINE" FOREIGN "$TUN_ID" "$IRAN_SUBNET" "$IRAN_MAIN_IP" "$LOCAL_MAIN_IP" &
    ENGINE_PID=$!
    sleep 1
    ip link set sip-tun up mtu 1200
    ip addr add 10.200.200.2/30 dev sip-tun

    IFS=',' read -ra PORTS <<< "$TUNNEL_PORTS"
    for P in "${PORTS[@]}"; do
        P=$(echo "$P" | tr -d ' ')
        [[ -z "$P" ]] && continue
        iptables -t nat -A SIPCHECK_PRE -i sip-tun -p tcp --dport "$P" -j DNAT --to-destination "127.0.0.1:${P}"
        iptables -t nat -A SIPCHECK_PRE -i sip-tun -p udp --dport "$P" -j DNAT --to-destination "127.0.0.1:${P}"
    done
    sysctl -w net.ipv4.conf.sip-tun.route_localnet=1 >/dev/null 2>&1
    iptables -t nat -A SIPCHECK_POST -o lo -j MASQUERADE
    wait $ENGINE_PID
fi
TEOF
    chmod +x "$TUNNEL_APPLY_PATH"

    cat <<EOF > /etc/systemd/system/sipcheck-tunnel.service
[Unit]
Description=SpoofIPChecker v${VERSION} Asymmetric Multi-IP ICMP Tunnel
After=network.target

[Service]
Type=simple
WorkingDirectory=${APP_DIR}
ExecStart=/bin/bash ${TUNNEL_APPLY_PATH}
ExecStopPost=/bin/bash -c "iptables -t nat -D PREROUTING -j SIPCHECK_PRE 2>/dev/null; iptables -t nat -D POSTROUTING -j SIPCHECK_POST 2>/dev/null; iptables -t nat -F SIPCHECK_PRE 2>/dev/null; iptables -t nat -X SIPCHECK_PRE 2>/dev/null; iptables -t nat -F SIPCHECK_POST 2>/dev/null; iptables -t nat -X SIPCHECK_POST 2>/dev/null"
Restart=always
RestartSec=2

[Install]
WantedBy=multi-user.target
EOF
    systemctl daemon-reload
}

show_tunnel_status() {
    source "$TUNNEL_CONF"
    STATS_FILE="${APP_DIR}/.tunnel_stats.json"
    echo -e "\n${CYAN}╔══════════════════════════════════════════════════════════════╗${NC}"
    echo -e "${CYAN}║      [◈] LIVE ASYMMETRIC ICMP-TYPE0 TUNNEL & TRAFFIC         ║${NC}"
    echo -e "${CYAN}╚══════════════════════════════════════════════════════════════╝${NC}"
    echo -e " ${WHITE}Role         :${NC} ${GREEN}${ROLE}${NC} (${YELLOW}ICMP Type 0 | ID: ${TUN_ID:-4422} | MTU 1200${NC})"
    echo -e " ${WHITE}Active Ports :${NC} ${YELLOW}${TUNNEL_PORTS}${NC}"

    if [[ "$ROLE" == "IRAN" ]]; then
        echo -e " ${WHITE}Foreign IP   :${NC} ${GREEN}${FOREIGN_IP}${NC}"
        if ping -c 1 -W 2 10.200.200.2 >/dev/null 2>&1; then
            RTT=$(ping -c 1 -W 2 10.200.200.2 2>/dev/null | awk -F'time=' '/time=/{print $2}')
            echo -e " ${WHITE}Tunnel Link  :${NC} ${GREEN}CONNECTED (Inner Ping: ${RTT})${NC}"
        else
            echo -e " ${WHITE}Tunnel Link  :${NC} ${RED}WAITING FOR FOREIGN ENDPOINT${NC}"
        fi
        echo -e "\n${CYAN}[*] Live Spoofed ICMP Packet Counters per GOLD-IP:${NC}"
        python3 - "$STATS_FILE" << 'EOF'
import json, sys
try:
    with open(sys.argv[1]) as f:
        data = json.load(f)
    for ip, st in data.items():
        print(f"    {ip:<18} | Packets: {st['pkts']:<8} | Bytes: {st['bytes']:<10}")
except Exception:
    print("    Initializing counters...")
EOF
    else
        echo -e " ${WHITE}Iran Subnet  :${NC} ${GREEN}${IRAN_SUBNET}${NC}"
        echo -e " ${WHITE}Iran Main IP :${NC} ${GREEN}${IRAN_MAIN_IP}${NC}"
        if ping -c 1 -W 2 10.200.200.1 >/dev/null 2>&1; then
            RTT=$(ping -c 1 -W 2 10.200.200.1 2>/dev/null | awk -F'time=' '/time=/{print $2}')
            echo -e " ${WHITE}Tunnel Link  :${NC} ${GREEN}CONNECTED (Inner Ping: ${RTT})${NC}"
        else
            echo -e " ${WHITE}Tunnel Link  :${NC} ${YELLOW}WAITING FOR IRAN TUNNEL ENDPOINT${NC}"
        fi
        echo -e "\n${CYAN}[*] Live Tunnel Traffic Counters:${NC}"
        python3 - "$STATS_FILE" << 'EOF'
import json, sys
try:
    with open(sys.argv[1]) as f:
        st = json.load(f)
    print(f"    RX (From Iran Spoofed) : {st.get('rx_pkts',0)} Packets | {st.get('rx_bytes',0)} Bytes")
    print(f"    TX (Direct to Iran IP) : {st.get('tx_pkts',0)} Packets | {st.get('tx_bytes',0)} Bytes")
except Exception:
    print("    Initializing counters...")
EOF
    fi
    echo -e "${CYAN}────────────────────────────────────────────────────────────────${NC}\n"
}

setup_tunnel_menu() {
    if systemctl is-active --quiet sipcheck-tunnel.service 2>/dev/null && [[ -f "$TUNNEL_CONF" ]]; then
        show_tunnel_status
        echo -e "  ${GREEN}1)${NC} ${WHITE}Refresh Status${NC}  ${GRAY}- Test inner tunnel ping & packet counters${NC}"
        echo -e "  ${YELLOW}2)${NC} ${WHITE}Reconfigure${NC}     ${GRAY}- Change Subnet, IP or Ports${NC}"
        echo -e "  ${RED}3)${NC} ${WHITE}Stop & Remove${NC}   ${GRAY}- Disable tunnel & clean rules${NC}"
        echo -e "  ${GRAY}0)${NC} ${WHITE}Back${NC}"
        read -p "Choose action [0-3]: " T_ACT
        case "$T_ACT" in
            1)
                show_tunnel_status
                return
                ;;
            3)
                systemctl disable --now sipcheck-tunnel.service >/dev/null 2>&1
                rm -f "$TUNNEL_CONF" "${APP_DIR}/.tunnel_stats.json"
                echo -e "${GREEN}[✓] Tunnel stopped and cleaned.${NC}"
                return
                ;;
            0)
                return
                ;;
        esac
    fi

    echo -e "\n${CYAN}[i] Select Server Role for Asymmetric Multi-IP ICMP Tunnel:${NC}"
    echo -e "    ${GREEN}1)${NC} ${WHITE}Iran Server${NC}     ${GRAY}- Encapsulate ICMP Type 0 & Spoof across GOLD-IPs${NC}"
    echo -e "    ${CYAN}2)${NC} ${WHITE}Foreign Server${NC}  ${GRAY}- Accept Iran Spoof Subnet & route back to Iran IP${NC}"
    read -p "Choose role [1-2]: " T_ROLE

    if [[ "$T_ROLE" == "1" ]]; then
        if [[ ! -s "$STATE_FILE" ]]; then
            echo -e "${RED}[✘] No GOLD-IPs found! Run Option 2 (Iran Server Scan) first.${NC}"
            return
        fi
        read -p "Enter Foreign Server IP: " F_IP
        read -p "Enter Tunnel Session ID (1-65000) [Default: 4422]: " T_ID
        T_ID=${T_ID:-4422}
        read -p "Enter User Service Ports to forward (comma-separated): " T_PORTS
        if [[ -z "$F_IP" || -z "$T_PORTS" ]]; then
            echo -e "${RED}[✘] Foreign IP and Service Ports are required.${NC}"
            return
        fi
        cat <<EOF > "$TUNNEL_CONF"
ROLE="IRAN"
TUN_ID="${T_ID}"
FOREIGN_IP="${F_IP}"
TUNNEL_PORTS="${T_PORTS}"
EOF
        build_tunnel_script
        systemctl restart sipcheck-tunnel.service >/dev/null 2>&1
        systemctl enable sipcheck-tunnel.service >/dev/null 2>&1
        sleep 1
        echo -e "\n${GREEN}[✓] Iran Asymmetric ICMP Tunnel is ACTIVE!${NC}"
        show_tunnel_status

    elif [[ "$T_ROLE" == "2" ]]; then
        read -p "Enter Iran Server Spoof Subnet (CIDR): " I_SUB
        read -p "Enter Iran Server Main IP: " I_IP
        read -p "Enter Tunnel Session ID (1-65000) [Default: 4422]: " T_ID
        T_ID=${T_ID:-4422}
        read -p "Enter User Service Ports to accept (comma-separated): " T_PORTS
        if [[ -z "$I_SUB" || -z "$I_IP" || -z "$T_PORTS" ]]; then
            echo -e "${RED}[✘] Iran Spoof Subnet, Main IP and Service Ports are required.${NC}"
            return
        fi
        cat <<EOF > "$TUNNEL_CONF"
ROLE="FOREIGN"
TUN_ID="${T_ID}"
IRAN_SUBNET="${I_SUB}"
IRAN_MAIN_IP="${I_IP}"
TUNNEL_PORTS="${T_PORTS}"
EOF
        build_tunnel_script
        systemctl restart sipcheck-tunnel.service >/dev/null 2>&1
        systemctl enable sipcheck-tunnel.service >/dev/null 2>&1
        sleep 1
        echo -e "\n${GREEN}[✓] Foreign Asymmetric ICMP Tunnel is ACTIVE!${NC}"
        show_tunnel_status
    fi
}

setup_foreign_server() {
    read -p "Enter Listening Port for UDP & TCP [Default: 19999]: " PORT
    PORT=${PORT:-19999}
    read -p "Set Secret Security Token (Optional, press Enter for none): " SECRET_TOKEN
    SECRET_TOKEN=${SECRET_TOKEN:-NONE}

    echo -e "\n${YELLOW}[*] Configuring Asymmetric Multi-Protocol Reflector (UDP + ICMP + TCP) on port $PORT...${NC}"

    systemctl disable --now sipcheck-reflector.service sipcheck-reflector.socket >/dev/null 2>&1
    rm -f /etc/systemd/system/sipcheck-reflector.socket /usr/local/bin/sipcheck-reflector.py 2>/dev/null

    if command -v ufw >/dev/null 2>&1 && ufw status | grep -q "Status: active"; then
        ufw allow "${PORT}/udp" >/dev/null 2>&1
        ufw allow "${PORT}/tcp" >/dev/null 2>&1
        echo -e "${GREEN}[✓] UFW rules added for UDP & TCP port $PORT.${NC}"
    fi
    if command -v iptables >/dev/null 2>&1; then
        if ! iptables -C INPUT -p udp --dport "$PORT" -j ACCEPT 2>/dev/null; then
            iptables -I INPUT -p udp --dport "$PORT" -j ACCEPT 2>/dev/null
        fi
        if ! iptables -C INPUT -p tcp --dport "$PORT" -j ACCEPT 2>/dev/null; then
            iptables -I INPUT -p tcp --dport "$PORT" -j ACCEPT 2>/dev/null
        fi
        if ! iptables -C INPUT -p icmp -j ACCEPT 2>/dev/null; then
            iptables -I INPUT -p icmp -j ACCEPT 2>/dev/null
        fi
        if ! iptables -C OUTPUT -p tcp --sport "$PORT" --tcp-flags RST RST -j DROP 2>/dev/null; then
            iptables -I OUTPUT -p tcp --sport "$PORT" --tcp-flags RST RST -j DROP 2>/dev/null
        fi
        echo -e "${GREEN}[✓] iptables rules & TCP RST suppression configured.${NC}"
    fi

    cat << 'PYEOF' > "$REFLECTOR_PATH"
import os, socket, signal, sys, threading, struct, subprocess

port = int(sys.argv[1]) if len(sys.argv) > 1 else 19999
expected_token = sys.argv[2] if len(sys.argv) > 2 else "NONE"

signal.signal(signal.SIGINT, lambda s, f: sys.exit(0))
signal.signal(signal.SIGTERM, lambda s, f: sys.exit(0))

def get_my_ip():
    try:
        iface = subprocess.check_output("ip -4 route show default | awk '{print $5; exit}'", shell=True).decode().strip()
        return subprocess.check_output(f"ip -o -4 addr show dev {iface} | awk '{{print $4}}' | cut -d/ -f1 | head -n1", shell=True).decode().strip()
    except Exception:
        return "0.0.0.0"

MY_FOREIGN_IP = get_my_ip()
udp_reply_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
raw_reply_sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW)
raw_reply_sock.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)

def checksum(msg):
    if len(msg) % 2 == 1:
        msg += b'\x00'
    s = 0
    for i in range(0, len(msg), 2):
        w = (msg[i] << 8) + msg[i+1]
        s += w
    s = (s >> 16) + (s & 0xffff)
    s += (s >> 16)
    return ~s & 0xffff

def send_custom_reply(iran_ip, reply_port, ret_proto, reply_bytes):
    try:
        if ret_proto == "ICMP":
            src_addr = socket.inet_aton(MY_FOREIGN_IP)
            dst_addr = socket.inet_aton(iran_ip)
            icmp_hdr = struct.pack('!BBHHH', 0, 0, 0, 54321, 1)
            icmp_chk = checksum(icmp_hdr + reply_bytes)
            icmp_hdr = struct.pack('!BBHHH', 0, 0, icmp_chk, 54321, 1)
            l4 = icmp_hdr + reply_bytes
            ip_hdr = struct.pack('!BBHHHBBH4s4s', (4 << 4) + 5, 0, 20 + len(l4), 11223, 0, 64, socket.IPPROTO_ICMP, 0, src_addr, dst_addr)
            ip_chk = checksum(ip_hdr)
            ip_hdr = struct.pack('!BBHHHBBH4s4s', (4 << 4) + 5, 0, 20 + len(l4), 11223, 0, 64, socket.IPPROTO_ICMP, ip_chk, src_addr, dst_addr)
            raw_reply_sock.sendto(ip_hdr + l4, (iran_ip, 0))
        elif ret_proto == "TCP":
            src_addr = socket.inet_aton(MY_FOREIGN_IP)
            dst_addr = socket.inet_aton(iran_ip)
            tcp_len = 20 + len(reply_bytes)
            tcp_hdr = struct.pack('!HHLLBBHHH', port, reply_port, 2000, 1001, (5 << 4), 24, 65535, 0, 0)
            pseudo = struct.pack('!4s4sBBH', src_addr, dst_addr, 0, socket.IPPROTO_TCP, tcp_len)
            tcp_chk = checksum(pseudo + tcp_hdr + reply_bytes)
            tcp_hdr = struct.pack('!HHLLBBHHH', port, reply_port, 2000, 1001, (5 << 4), 24, 65535, tcp_chk, 0)
            l4 = tcp_hdr + reply_bytes
            ip_hdr = struct.pack('!BBHHHBBH4s4s', (4 << 4) + 5, 0, 20 + len(l4), 11223, 0, 64, socket.IPPROTO_TCP, 0, src_addr, dst_addr)
            ip_chk = checksum(ip_hdr)
            ip_hdr = struct.pack('!BBHHHBBH4s4s', (4 << 4) + 5, 0, 20 + len(l4), 11223, 0, 64, socket.IPPROTO_TCP, ip_chk, src_addr, dst_addr)
            raw_reply_sock.sendto(ip_hdr + l4, (iran_ip, 0))
        else:
            udp_reply_sock.sendto(reply_bytes, (iran_ip, reply_port))
    except Exception:
        pass

def handle_payload(raw_bytes):
    try:
        idx = raw_bytes.find(b'SIP:')
        if idx == -1:
            return
        end_idx = raw_bytes.find(b'|PAD', idx)
        if end_idx != -1:
            raw_bytes = raw_bytes[idx:end_idx]
        else:
            raw_bytes = raw_bytes[idx:]
        text = raw_bytes.decode(errors='ignore').strip('\x00\r\n ')
        parts = text.split(':')
        if len(parts) >= 5:
            token, spoof_ip, iran_ip, reply_port = parts[1], parts[2], parts[3], int(parts[4])
            if expected_token != "NONE" and token != expected_token:
                return
            ret_proto = "UDP"
            seq = ""
            if len(parts) >= 6:
                if parts[5] in ("UDP", "ICMP", "TCP"):
                    ret_proto = parts[5]
                    if len(parts) >= 7:
                        seq = f":{parts[6]}"
                else:
                    seq = f":{parts[5]}"
            send_custom_reply(iran_ip, reply_port, ret_proto, f'OK:{spoof_ip}{seq}'.encode())
    except Exception:
        pass

def udp_listener():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(('0.0.0.0', port))
    while True:
        try:
            data, _ = s.recvfrom(4096)
            handle_payload(data)
        except Exception:
            pass

def icmp_listener():
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
        while True:
            pkt, _ = s.recvfrom(4096)
            ihl = (pkt[0] & 0x0F) * 4
            if len(pkt) > ihl + 8:
                if pkt[ihl] == 8:
                    handle_payload(pkt[ihl+8:])
    except Exception:
        pass

def tcp_raw_listener():
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_TCP)
        while True:
            pkt, _ = s.recvfrom(4096)
            ihl = (pkt[0] & 0x0F) * 4
            if len(pkt) >= ihl + 20:
                dst_port = struct.unpack('!H', pkt[ihl+2:ihl+4])[0]
                if dst_port == port:
                    doff = ((pkt[ihl+12] >> 4) & 0x0F) * 4
                    if len(pkt) > ihl + doff:
                        handle_payload(pkt[ihl+doff:])
    except Exception:
        pass

threading.Thread(target=udp_listener, daemon=True).start()
threading.Thread(target=icmp_listener, daemon=True).start()
threading.Thread(target=tcp_raw_listener, daemon=True).start()

while True:
    signal.pause()
PYEOF

    cat <<EOF > /etc/systemd/system/sipcheck-reflector.service
[Unit]
Description=SpoofIPChecker v${VERSION} Asymmetric Multi-Protocol Reflector
After=network.target

[Service]
Type=simple
WorkingDirectory=${APP_DIR}
ExecStart=/usr/bin/python3 ${REFLECTOR_PATH} ${PORT} ${SECRET_TOKEN}
Restart=always
RestartSec=2

[Install]
WantedBy=multi-user.target
EOF

    systemctl daemon-reload
    systemctl enable --now sipcheck-reflector.service >/dev/null 2>&1

    if systemctl is-active --quiet sipcheck-reflector.service; then
        echo -e "${GREEN}[✓] Asymmetric Multi-Protocol Reflector is ARMED!${NC}"
        echo -e "\n${CYAN}┌──────────────────────────────────────────────────────────────┐${NC}"
        echo -e "${CYAN}│${NC} ${WHITE}Foreign Server Ready (Supports MTU 1400 & Cross-Protocols)${NC}   ${CYAN}│${NC}"
        echo -e "${CYAN}│${NC} ${GRAY}IP Address:${NC} ${GREEN}${MY_IP}${NC}   ${GRAY}Port (UDP/TCP):${NC} ${GREEN}${PORT}${NC}              ${CYAN}│${NC}"
        echo -e "${CYAN}│${NC} ${GRAY}Auth Token:${NC} ${YELLOW}${SECRET_TOKEN}${NC}   ${GRAY}Tx/Rx Modes:${NC} ${WHITE}UDP / ICMP / TCP${NC}        ${CYAN}│${NC}"
        echo -e "${CYAN}└──────────────────────────────────────────────────────────────┘${NC}\n"
    else
        echo -e "${RED}[✘] Failed to start reflector service. Check: journalctl -u sipcheck-reflector.service${NC}\n"
    fi
}

install_background_watchdog() {
    cat << 'WDEOF' > "$WATCHDOG_PATH"
import os, sys, json, time, socket, struct, threading, subprocess
from datetime import datetime

APP_DIR = "/root/SpoofIPChecker"
STATE_FILE = os.path.join(APP_DIR, ".watchdog_state.json")
LATEST_REPORT = os.path.join(APP_DIR, "latest_report.txt")

if not os.path.exists(STATE_FILE):
    sys.exit(0)

with open(STATE_FILE) as f:
    st = json.load(f)

dest_ip = st["dest_ip"]
dest_port = int(st["dest_port"])
my_ip = st["my_ip"]
subnet = st["subnet"]
token = st["token"]
tx_proto = st["tx_proto"]
rx_proto = st["rx_proto"]
urpf_status = st["urpf_status"]
working_combos = st["working_combos"]
all_ips = st["all_ips"]
gold_ips = st["gold_ips"]
ver = st.get("version", "0.2.6")

if not gold_ips or not all_ips:
    sys.exit(0)

subprocess.run(["iptables", "-I", "INPUT", "-s", dest_ip, "-j", "ACCEPT"], stderr=subprocess.DEVNULL)

try:
    udp_rx = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp_rx.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    udp_rx.bind(('0.0.0.0', 0))
    local_port = udp_rx.getsockname()[1]

    if rx_proto == 'ICMP':
        rx_sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
    elif rx_proto == 'TCP':
        rx_sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_TCP)
    else:
        rx_sock = udp_rx

    raw = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW)
    raw.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)

    def checksum(msg):
        if len(msg) % 2 == 1:
            msg += b'\x00'
        s = 0
        for i in range(0, len(msg), 2):
            w = (msg[i] << 8) + msg[i+1]
            s += w
        s = (s >> 16) + (s & 0xffff)
        s += (s >> 16)
        return ~s & 0xffff

    def build_packet(src_ip, payload):
        src_addr = socket.inet_aton(src_ip)
        dst_addr = socket.inet_aton(dest_ip)
        ip_ihl_ver = (4 << 4) + 5
        if tx_proto == 'ICMP':
            icmp_hdr = struct.pack('!BBHHH', 8, 0, 0, 12345, 1)
            icmp_chk = checksum(icmp_hdr + payload)
            icmp_hdr = struct.pack('!BBHHH', 8, 0, icmp_chk, 12345, 1)
            l4_data = icmp_hdr + payload
            ip_proto = socket.IPPROTO_ICMP
        elif tx_proto == 'TCP':
            tcp_len = 20 + len(payload)
            tcp_hdr = struct.pack('!HHLLBBHHH', local_port, dest_port, 1001, 1, (5 << 4), 24, 65535, 0, 0)
            pseudo = struct.pack('!4s4sBBH', src_addr, dst_addr, 0, socket.IPPROTO_TCP, tcp_len)
            tcp_chk = checksum(pseudo + tcp_hdr + payload)
            tcp_hdr = struct.pack('!HHLLBBHHH', local_port, dest_port, 1001, 1, (5 << 4), 24, 65535, tcp_chk, 0)
            l4_data = tcp_hdr + payload
            ip_proto = socket.IPPROTO_TCP
        else:
            udp_len = 8 + len(payload)
            l4_data = struct.pack('!HHHH', local_port, dest_port, udp_len, 0) + payload
            ip_proto = socket.IPPROTO_UDP
        ip_tot_len = 20 + len(l4_data)
        ip_hdr = struct.pack('!BBHHHBBH4s4s', ip_ihl_ver, 0, ip_tot_len, 54321, 0, 64, ip_proto, 0, src_addr, dst_addr)
        ip_chk = checksum(ip_hdr)
        ip_hdr = struct.pack('!BBHHHBBH4s4s', ip_ihl_ver, 0, ip_tot_len, 54321, 0, 64, ip_proto, ip_chk, src_addr, dst_addr)
        return ip_hdr + l4_data

    def extract_ok(pkt):
        if rx_proto == 'UDP':
            return pkt if pkt.startswith(b'OK:') else None
        ihl = (pkt[0] & 0x0F) * 4
        if rx_proto == 'ICMP' and len(pkt) > ihl + 8:
            body = pkt[ihl+8:]
            idx = body.find(b'OK:')
            return body[idx:] if idx != -1 else None
        if rx_proto == 'TCP' and len(pkt) >= ihl + 20:
            dst_p = struct.unpack('!H', pkt[ihl+2:ihl+4])[0]
            if dst_p == local_port:
                doff = ((pkt[ihl+12] >> 4) & 0x0F) * 4
                body = pkt[ihl+doff:]
                idx = body.find(b'OK:')
                return body[idx:] if idx != -1 else None
        return None

    def audit_ip_mtu(sip, count=15):
        sent_times = {}
        rtts = []
        done = False

        def rx_w():
            rx_sock.settimeout(0.15)
            while not done:
                try:
                    data, _ = rx_sock.recvfrom(4096)
                    now = time.time()
                    ok_data = extract_ok(data)
                    if ok_data:
                        parts = ok_data.decode(errors='ignore').strip('\x00\r\n ').split(':')
                        if len(parts) == 3 and parts[0] == 'OK' and parts[1] == sip:
                            seq = int(parts[2])
                            if seq in sent_times:
                                rtts.append((now - sent_times[seq]) * 1000.0)
                except Exception:
                    pass

        t = threading.Thread(target=rx_w, daemon=True)
        t.start()
        for seq in range(count):
            base_msg = f'SIP:{token}:{sip}:{my_ip}:{local_port}:{rx_proto}:{seq}|PAD'.encode()
            pad_len = max(0, 1340 - len(base_msg))
            payload = base_msg + (b'X' * pad_len)
            sent_times[seq] = time.time()
            raw.sendto(build_packet(sip, payload), (dest_ip, 0))
            time.sleep(0.025)
        time.sleep(0.45)
        done = True
        t.join(timeout=1)
        recv = len(rtts)
        loss = ((count - recv) / count) * 100.0
        avg_rtt = (sum(rtts) / recv) if recv > 0 else 9999.0
        return loss, avg_rtt, recv

    healthy = []
    needs_heal = False
    for sip in gold_ips:
        loss, avg_rtt, recv = audit_ip_mtu(sip)
        if loss <= 15.0 and recv > 0:
            healthy.append((loss, avg_rtt, recv, sip))
        else:
            needs_heal = True

    if needs_heal:
        candidates = [ip for ip in all_ips if ip not in [x[3] for x in healthy]]
        for cand in candidates:
            if len(healthy) >= 10:
                break
            loss, avg_rtt, recv = audit_ip_mtu(cand)
            if loss <= 15.0 and recv > 0:
                healthy.append((loss, avg_rtt, recv, cand))

    healthy.sort(key=lambda x: (x[0], x[1]))
    top_gold = healthy[:10]
    new_gold_ips = [x[3] for x in top_gold]

    if new_gold_ips:
        st["gold_ips"] = new_gold_ips
        st["last_check"] = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        with open(STATE_FILE, 'w') as f:
            json.dump(st, f, indent=2)

        active_label = f"{tx_proto}->{rx_proto}" if tx_proto != rx_proto else tx_proto
        report_lines = []
        report_lines.append("======================================================================")
        report_lines.append(f"  SpoofIPChecker v{ver} - Comprehensive Spoofing & uRPF Audit Report")
        report_lines.append("======================================================================")
        report_lines.append("")
        report_lines.append("[1. SCAN SUMMARY & METADATA]")
        report_lines.append(f"Last Verified    : {st['last_check']} (Auto-Watchdog MTU 1400)")
        report_lines.append(f"Iran Source IP   : {my_ip}")
        report_lines.append(f"Scanned Subnet   : {subnet}.0/24")
        report_lines.append(f"Foreign Target   : {dest_ip}:{dest_port}")
        report_lines.append(f"uRPF Status      : {urpf_status}")
        report_lines.append(f"Active Protocol  : {active_label} (All Open Paths: {', '.join(working_combos)})")
        report_lines.append(f"Total Valid IPs  : {len(all_ips)} / 254")
        report_lines.append("")
        report_lines.append("[2. TOP 10 GOLD-IPs - READY FOR TUNNEL CONFIG (INLINE)]")
        report_lines.append(",".join(new_gold_ips))
        report_lines.append("")
        report_lines.append("[3. TOP 10 GOLD-IPs - DETAILED STABILITY METRICS (MTU 1400)]")
        report_lines.append(f"{'Rank':<6} {'Spoofed IP':<18} {'Protocol':<12} {'Sent':<6} {'Recv':<6} {'Loss %':<10} {'Avg Ping':<10}")
        report_lines.append("-" * 70)
        for rank, (loss, avg_rtt, recv, sip) in enumerate(top_gold, 1):
            report_lines.append(f"#{rank:<5} {sip:<18} {active_label:<12} 15     {recv:<6} {loss:>5.1f}%     {avg_rtt:>6.1f} ms")
        report_lines.append("")
        report_lines.append("[4. ALL VALID SPOOFABLE IPs - INLINE & LIST]")
        report_lines.append("# --- Inline Format ---")
        report_lines.append(",".join(all_ips))
        report_lines.append("")
        report_lines.append("# --- Line-by-Line Format ---")
        for ip in all_ips:
            report_lines.append(ip)
        report_lines.append("")

        sub_rep = os.path.join(APP_DIR, f"report_{subnet}.0.txt")
        txt_out = "\n".join(report_lines)
        with open(LATEST_REPORT, 'w', encoding='utf-8') as f:
            f.write(txt_out)
        with open(sub_rep, 'w', encoding='utf-8') as f:
            f.write(txt_out)

    if rx_sock != udp_rx:
        rx_sock.close()
    udp_rx.close()
    raw.close()
finally:
    subprocess.run(["iptables", "-D", "INPUT", "-s", dest_ip, "-j", "ACCEPT"], stderr=subprocess.DEVNULL)
WDEOF

    cat <<EOF > /etc/systemd/system/sipcheck-watchdog.service
[Unit]
Description=SpoofIPChecker v${VERSION} Background MTU & Health Watchdog
After=network.target

[Service]
Type=oneshot
WorkingDirectory=${APP_DIR}
ExecStart=/usr/bin/python3 ${WATCHDOG_PATH}
EOF

    cat <<EOF > /etc/systemd/system/sipcheck-watchdog.timer
[Unit]
Description=Run SpoofIPChecker Watchdog every 6 hours

[Timer]
OnBootSec=10min
OnUnitActiveSec=6h
Persistent=true

[Install]
WantedBy=timers.target
EOF

    systemctl daemon-reload
    systemctl enable --now sipcheck-watchdog.timer >/dev/null 2>&1
}

select_protocol() {
    echo -e "\n${CYAN}[i] Select Spoofing Transport Mode:${NC}"
    echo -e "    ${GREEN}1)${NC} ${WHITE}AUTO${NC}        ${GRAY}- Auto-Test Symmetric & Asymmetric Combos (Default)${NC}"
    echo -e "    ${YELLOW}2)${NC} ${WHITE}ASYMMETRIC${NC}  ${GRAY}- Custom Mix (e.g. Iran ICMP -> Foreign UDP/TCP)${NC}"
    read -p "Choose mode [1-2, Default: 1]: " P_CHOICE
    case "$P_CHOICE" in
        2)
            echo -e "\n  ${CYAN}Outbound Protocol (Iran -> Foreign):${NC} 1) UDP  2) ICMP  3) TCP"
            read -p "  Select Outbound [1-3, Default: 2]: " OUT_C
            case "$OUT_C" in
                1) TX_PROTO="UDP" ;;
                3) TX_PROTO="TCP" ;;
                *) TX_PROTO="ICMP" ;;
            esac
            echo -e "  ${CYAN}Return Protocol (Foreign -> Iran):${NC}   1) UDP  2) ICMP  3) TCP"
            read -p "  Select Return [1-3, Default: 1]: " IN_C
            case "$IN_C" in
                2) RX_PROTO="ICMP" ;;
                3) RX_PROTO="TCP" ;;
                *) RX_PROTO="UDP" ;;
            esac
            ;;
        *) TX_PROTO="AUTO"; RX_PROTO="AUTO" ;;
    esac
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
                echo -e "    ${GREEN}${idx})${NC} ${WHITE}${p_ip}:${p_port}${NC} ${GRAY}(Token: ${p_tok})${NC}"
            done <<< "$PROFILE_LIST"
            echo -e "    ${YELLOW}N)${NC} ${WHITE}Enter a new server${NC}"
            read -p "Select profile number or 'N' [Default: 1]: " PROF_CHOICE
            PROF_CHOICE=${PROF_CHOICE:-1}

            if [[ "$PROF_CHOICE" =~ ^[0-9]+$ ]]; then
                SELECTED=$(echo "$PROFILE_LIST" | awk -F'|' -v id="$PROF_CHOICE" '$1==id {print $0}')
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
    read -p "Enter Target Port [Default: 19999]: " INPUT_PORT
    DEST_PORT=${INPUT_PORT:-19999}
    read -p "Enter Secret Security Token [Default: NONE]: " INPUT_TOKEN
    SECRET_TOKEN=${INPUT_TOKEN:-NONE}

    python3 - "$PROFILES_FILE" "$DEST_IP" "$DEST_PORT" "$SECRET_TOKEN" << 'EOF'
import json, sys, os
path, ip, port, token = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]
data = []
if os.path.exists(path):
    try:
        with open(path) as f:
            data = json.load(f)
    except Exception:
        data = []
data = [d for d in data if not (d['ip'] == ip and str(d['port']) == str(port))]
data.insert(0, {'ip': ip, 'port': port, 'token': token})
with open(path, 'w') as f:
    json.dump(data[:10], f, indent=2)
EOF
}

run_scanner() {
    local CLI_MODE="$1"
    if [[ "$CLI_MODE" != "CLI" ]]; then
        select_or_enter_profile
        if [[ -z "$DEST_IP" ]]; then
            echo -e "${RED}[✘] Foreign Server IP is required.${NC}"
            return
        fi
        select_protocol
        read -p "Enter Target /24 Subnet to Scan (leave empty for local subnet): " CUSTOM_SUBNET
    fi

    TX_PROTO=${TX_PROTO:-AUTO}
    RX_PROTO=${RX_PROTO:-AUTO}

    if [[ -n "$CUSTOM_SUBNET" ]]; then
        SCAN_SUBNET=$(echo "$CUSTOM_SUBNET" | cut -d. -f1-3)
    else
        SCAN_SUBNET="$SUBNET"
    fi

    SUBNET_REPORT="${APP_DIR}/report_${SCAN_SUBNET}.0.txt"

    rm -f "${APP_DIR}/valid_spoof_ips.txt" "${APP_DIR}/valid_spoof_ips_inline.txt" "${APP_DIR}/GOLD-IP.txt" "${APP_DIR}/GOLD-IP_inline.txt" "${APP_DIR}/GOLD-IP_report.txt" "${APP_DIR}/.active_proto" 2>/dev/null

    FW_ADDED="0"
    if command -v iptables >/dev/null 2>&1; then
        if ! iptables -C INPUT -s "$DEST_IP" -j ACCEPT 2>/dev/null; then
            iptables -I INPUT -s "$DEST_IP" -j ACCEPT 2>/dev/null
            FW_ADDED="1"
        fi
    fi

    echo -e "\n${CYAN}┌──────────────────────────────────────────────────────────────┐${NC}"
    echo -e "${CYAN}│${NC} ${WHITE}Source IP :${NC} ${GREEN}$MY_IP${NC}   ${WHITE}Mode:${NC} ${YELLOW}${TX_PROTO} -> ${RX_PROTO}${NC}"
    echo -e "${CYAN}│${NC} ${WHITE}Scan Range:${NC} ${GREEN}${SCAN_SUBNET}.1 - ${SCAN_SUBNET}.254${NC}"
    echo -e "${CYAN}│${NC} ${WHITE}Target    :${NC} ${GREEN}$DEST_IP:$DEST_PORT (Token: $SECRET_TOKEN)${NC}"
    echo -e "${CYAN}└──────────────────────────────────────────────────────────────┘${NC}\n"

    python3 - "$VERSION" "$DEST_IP" "$DEST_PORT" "$MY_IP" "$SCAN_SUBNET" "$SECRET_TOKEN" "$TX_PROTO" "$RX_PROTO" "$LATEST_REPORT" "$SUBNET_REPORT" "$STATE_FILE" << 'EOF'
import socket, struct, time, threading, sys, json
from datetime import datetime

ver = sys.argv[1]
dest_ip = sys.argv[2]
dest_port = int(sys.argv[3])
my_ip = sys.argv[4]
subnet = sys.argv[5]
token = sys.argv[6]
req_tx = sys.argv[7]
req_rx = sys.argv[8]
latest_report = sys.argv[9]
subnet_report = sys.argv[10]
state_file = sys.argv[11]

valid_ips = set()
done = False

udp_rx = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
udp_rx.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
udp_rx.bind(('0.0.0.0', 0))
local_port = udp_rx.getsockname()[1]

try:
    raw = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW)
    raw.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
except PermissionError:
    print('\033[0;31m[✘] Raw socket permission denied.\033[0m')
    sys.exit(1)

def checksum(msg):
    if len(msg) % 2 == 1:
        msg += b'\x00'
    s = 0
    for i in range(0, len(msg), 2):
        w = (msg[i] << 8) + msg[i+1]
        s += w
    s = (s >> 16) + (s & 0xffff)
    s += (s >> 16)
    return ~s & 0xffff

def build_packet(src_ip, payload, use_tx):
    src_addr = socket.inet_aton(src_ip)
    dst_addr = socket.inet_aton(dest_ip)
    ip_ihl_ver = (4 << 4) + 5

    if use_tx == 'ICMP':
        icmp_hdr = struct.pack('!BBHHH', 8, 0, 0, 12345, 1)
        icmp_chk = checksum(icmp_hdr + payload)
        icmp_hdr = struct.pack('!BBHHH', 8, 0, icmp_chk, 12345, 1)
        l4_data = icmp_hdr + payload
        ip_proto = socket.IPPROTO_ICMP
    elif use_tx == 'TCP':
        tcp_len = 20 + len(payload)
        tcp_hdr = struct.pack('!HHLLBBHHH', local_port, dest_port, 1001, 1, (5 << 4), 24, 65535, 0, 0)
        pseudo = struct.pack('!4s4sBBH', src_addr, dst_addr, 0, socket.IPPROTO_TCP, tcp_len)
        tcp_chk = checksum(pseudo + tcp_hdr + payload)
        tcp_hdr = struct.pack('!HHLLBBHHH', local_port, dest_port, 1001, 1, (5 << 4), 24, 65535, tcp_chk, 0)
        l4_data = tcp_hdr + payload
        ip_proto = socket.IPPROTO_TCP
    else:
        udp_len = 8 + len(payload)
        l4_data = struct.pack('!HHHH', local_port, dest_port, udp_len, 0) + payload
        ip_proto = socket.IPPROTO_UDP

    ip_tot_len = 20 + len(l4_data)
    ip_hdr = struct.pack('!BBHHHBBH4s4s', ip_ihl_ver, 0, ip_tot_len, 54321, 0, 64, ip_proto, 0, src_addr, dst_addr)
    ip_chk = checksum(ip_hdr)
    ip_hdr = struct.pack('!BBHHHBBH4s4s', ip_ihl_ver, 0, ip_tot_len, 54321, 0, 64, ip_proto, ip_chk, src_addr, dst_addr)
    return ip_hdr + l4_data

def extract_ok(pkt, use_rx):
    if use_rx == 'UDP':
        return pkt if pkt.startswith(b'OK:') else None
    ihl = (pkt[0] & 0x0F) * 4
    if use_rx == 'ICMP' and len(pkt) > ihl + 8:
        body = pkt[ihl+8:]
        idx = body.find(b'OK:')
        return body[idx:] if idx != -1 else None
    if use_rx == 'TCP' and len(pkt) >= ihl + 20:
        dst_p = struct.unpack('!H', pkt[ihl+2:ihl+4])[0]
        if dst_p == local_port:
            doff = ((pkt[ihl+12] >> 4) & 0x0F) * 4
            body = pkt[ihl+doff:]
            idx = body.find(b'OK:')
            return body[idx:] if idx != -1 else None
    return None

def drain_socket(sock):
    sock.setblocking(False)
    while True:
        try:
            sock.recvfrom(4096)
        except Exception:
            break
    sock.setblocking(True)

def probe_pair(test_tx, test_rx):
    if test_rx == 'ICMP':
        s_rx = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
    elif test_rx == 'TCP':
        s_rx = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_TCP)
    else:
        s_rx = udp_rx

    drain_socket(s_rx)
    s_rx.settimeout(0.5)
    ok = False
    for _ in range(3):
        try:
            if test_rx == 'UDP':
                hs_payload = f'SIP:{token}:HANDSHAKE:{my_ip}:{local_port}'.encode()
            else:
                hs_payload = f'SIP:{token}:HANDSHAKE:{my_ip}:{local_port}:{test_rx}'.encode()
            raw.sendto(build_packet(my_ip, hs_payload, test_tx), (dest_ip, 0))
            deadline = time.time() + 1.5
            while time.time() < deadline:
                try:
                    data, _ = s_rx.recvfrom(4096)
                    res = extract_ok(data, test_rx)
                    if res and res.startswith(b'OK:HANDSHAKE'):
                        ok = True
                        break
                except socket.timeout:
                    pass
            if ok:
                break
        except Exception:
            pass
    if s_rx != udp_rx:
        s_rx.close()
    return ok

sel_tx = None
sel_rx = None
working_combos = []

if req_tx == 'AUTO':
    print('\033[1;33m[*] AUTO Mode: Probing Symmetric & Asymmetric paths (UDP / ICMP / TCP)...\033[0m')
    combos = [
        ('UDP', 'UDP'),
        ('ICMP', 'ICMP'),
        ('TCP', 'TCP'),
        ('ICMP', 'UDP'),
        ('ICMP', 'TCP'),
        ('TCP', 'UDP')
    ]
    for tx_c, rx_c in combos:
        label = f"{tx_c}->{rx_c}" if tx_c != rx_c else tx_c
        sys.stdout.write(f'    -> Testing {label:<11} ... ')
        sys.stdout.flush()
        if probe_pair(tx_c, rx_c):
            print('\033[0;32mOPEN\033[0m')
            working_combos.append(label)
            if sel_tx is None:
                sel_tx, sel_rx = tx_c, rx_c
        else:
            print('\033[0;31mBLOCKED\033[0m')
    if sel_tx:
        chosen_lbl = f"{sel_tx}->{sel_rx}" if sel_tx != sel_rx else sel_tx
        print(f'\n\033[0;32m[✓] Auto-Selected Path: {chosen_lbl}\033[0m (Working: {", ".join(working_combos)})\n')
else:
    label = f"{req_tx}->{req_rx}" if req_tx != req_rx else req_tx
    sys.stdout.write(f'\033[0;90m[*] Handshaking via [{label}] with Foreign Reflector... \033[0m')
    sys.stdout.flush()
    if probe_pair(req_tx, req_rx):
        sel_tx, sel_rx = req_tx, req_rx
        working_combos.append(label)
        print('\033[0;32mCONNECTED!\033[0m\n')
    else:
        print('\033[0;31mFAILED!\033[0m')

if not sel_tx:
    print(f'\n\033[0;31m[✘] Cannot reach or authenticate with {dest_ip}:{dest_port} on any path!\033[0m')
    print('\033[1;33m[!] Checklist to fix:\033[0m')
    print(f'    1. Run sipcheck on {dest_ip} and select Option 1 (port {dest_port}).')
    print(f'    2. Verify Secret Token matches ({token}).')
    print(f'    3. Allow port {dest_port} (UDP/TCP) & ICMP in Foreign Server cloud panel.')
    udp_rx.close()
    raw.close()
    sys.exit(1)

if sel_rx == 'ICMP':
    rx_sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
elif sel_rx == 'TCP':
    rx_sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_TCP)
else:
    rx_sock = udp_rx

def send_spoof(src_ip, seq=None, mtu_pad=False):
    try:
        if seq is None:
            if sel_rx == 'UDP':
                payload = f'SIP:{token}:{src_ip}:{my_ip}:{local_port}'.encode()
            else:
                payload = f'SIP:{token}:{src_ip}:{my_ip}:{local_port}:{sel_rx}'.encode()
        else:
            if mtu_pad:
                base_msg = f'SIP:{token}:{src_ip}:{my_ip}:{local_port}:{sel_rx}:{seq}|PAD'.encode()
                pad_len = max(0, 1340 - len(base_msg))
                payload = base_msg + (b'X' * pad_len)
            else:
                payload = f'SIP:{token}:{src_ip}:{my_ip}:{local_port}:{sel_rx}:{seq}'.encode()
        raw.sendto(build_packet(src_ip, payload, sel_tx), (dest_ip, 0))
    except Exception:
        pass

def listener():
    rx_sock.settimeout(0.3)
    while not done:
        try:
            data, _ = rx_sock.recvfrom(4096)
            res = extract_ok(data, sel_rx)
            if res and res.startswith(b'OK:'):
                ip_val = res.decode(errors='ignore').strip('\x00\r\n ').split(':')[1]
                if ip_val != 'HANDSHAKE':
                    valid_ips.add(ip_val)
        except socket.timeout:
            pass

t = threading.Thread(target=listener, daemon=True)
t.start()

active_label = f"{sel_tx}->{sel_rx}" if sel_tx != sel_rx else sel_tx
print(f'\033[1;33m[1/3] Probing uRPF boundaries via [{active_label}] (Global & National IPs)...\033[0m')
probes = ['1.1.1.1', '8.8.8.8', '2.144.10.10', '5.52.10.10']
for p in probes:
    send_spoof(p)
    time.sleep(0.015)

for rnd in (1, 2):
    print(f'\033[1;33m[{rnd+1}/3] Sweeping {subnet}.0/24 via [{active_label}] (Pass {rnd}/2)...\033[0m')
    for i in range(1, 255):
        src = f'{subnet}.{i}'
        if src == my_ip:
            continue
        send_spoof(src)
        if i % 25 == 0 or i == 254:
            pct = int((i / 254) * 100)
            bar = '█' * (pct // 5) + '░' * (20 - (pct // 5))
            sys.stdout.write(f'\r      \033[0;36m[{bar}] {pct}%\033[0m  Found: \033[0;32m{len(valid_ips)}\033[0m')
            sys.stdout.flush()
        time.sleep(0.005)
    print()

print('\033[0;90m[*] Collecting delayed packets (1.5s)...\033[0m')
time.sleep(1.5)
done = True
t.join(timeout=1)

sorted_ips = sorted(valid_ips, key=lambda ip: list(map(int, ip.split('.'))))

if any(x in valid_ips for x in ['1.1.1.1', '8.8.8.8']):
    urpf_status = "GOLD (No uRPF - Full Arbitrary IP Spoofing Allowed)"
    banner_line = '\033[0;32m║\033[0m \033[1;33m[★] STATUS: GOLD   (No uRPF - Full Arbitrary IP Spoofing!)   \033[0;32m║\033[0m'
elif any(x in valid_ips for x in ['2.144.10.10', '5.52.10.10']):
    urpf_status = "NATIONAL (Iran-Wide Spoofing Allowed)"
    banner_line = '\033[0;32m║\033[0m \033[1;36m[◈] STATUS: NATIONAL (Iran-Wide Spoofing Allowed!)          \033[0;32m║\033[0m'
elif len(sorted_ips) > 0:
    urpf_status = "SILVER (Local /24 Subnet Spoofing Allowed)"
    banner_line = '\033[0;32m║\033[0m \033[0;36m[✓] STATUS: SILVER (Local /24 Subnet Spoofing Allowed)      \033[0;32m║\033[0m'
else:
    urpf_status = "LOCKED (Strict uRPF Enabled on Datacenter)"
    banner_line = '\033[0;32m║\033[0m \033[0;31m[✘] STATUS: LOCKED (Strict uRPF Enabled on Datacenter)      \033[0;32m║\033[0m'

print('\n\033[0;32m╔══════════════════════════════════════════════════════════════╗\033[0m')
print(banner_line)
print('\033[0;32m╚══════════════════════════════════════════════════════════════╝\033[0m')
print(f' \033[1;37mProtocol Answered    :\033[0m \033[1;33m{active_label}\033[0m (All Open: {", ".join(working_combos)})')
print(f' \033[1;37mValid Spoof IPs Found:\033[0m \033[0;32m{len(sorted_ips)} / 254\033[0m')

top_gold = []
count = 15

if sorted_ips:
    print(f'\n\033[1;33m[*] Auditing ALL {len(sorted_ips)} clean IPs with MTU 1400 via [{active_label}]...\033[0m')
    total = len(sorted_ips)
    results = []
    drain_socket(rx_sock)

    for idx, sip in enumerate(sorted_ips, 1):
        sent_times = {}
        rtts = []
        b_done = False

        def rx_worker():
            rx_sock.settimeout(0.15)
            while not b_done:
                try:
                    data, _ = rx_sock.recvfrom(4096)
                    now = time.time()
                    ok_data = extract_ok(data, sel_rx)
                    if ok_data:
                        parts = ok_data.decode(errors='ignore').strip('\x00\r\n ').split(':')
                        if len(parts) == 3 and parts[0] == 'OK' and parts[1] == sip:
                            seq = int(parts[2])
                            if seq in sent_times:
                                rtts.append((now - sent_times[seq]) * 1000.0)
                except Exception:
                    pass

        bt = threading.Thread(target=rx_worker, daemon=True)
        bt.start()

        for seq in range(count):
            sent_times[seq] = time.time()
            send_spoof(sip, seq, mtu_pad=True)
            time.sleep(0.025)

        time.sleep(0.45)
        b_done = True
        bt.join(timeout=1)

        recv = len(rtts)
        loss = ((count - recv) / count) * 100.0
        avg_rtt = (sum(rtts) / recv) if recv > 0 else 9999.0
        results.append((loss, avg_rtt, recv, sip))

        pct = int((idx / total) * 100)
        bar = '█' * (pct // 5) + '░' * (20 - (pct // 5))
        sys.stdout.write(f'\r      \033[0;36m[{bar}] {pct}%\033[0m  MTU Audited: \033[0;32m{idx}/{total}\033[0m ({sip})   ')
        sys.stdout.flush()

    print('\n')
    valid_ranked = [r for r in results if r[2] > 0]
    valid_ranked.sort(key=lambda x: (x[0], x[1]))
    top_gold = valid_ranked[:10]

if rx_sock != udp_rx:
    rx_sock.close()
udp_rx.close()
raw.close()

gold_ips = [r[3] for r in top_gold]
gold_inline = ",".join(gold_ips) if gold_ips else "NONE"
now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

report_lines = []
report_lines.append("======================================================================")
report_lines.append(f"  SpoofIPChecker v{ver} - Comprehensive Spoofing & uRPF Audit Report")
report_lines.append("======================================================================")
report_lines.append("")
report_lines.append("[1. SCAN SUMMARY & METADATA]")
report_lines.append(f"Date & Time      : {now_str}")
report_lines.append(f"Iran Source IP   : {my_ip}")
report_lines.append(f"Scanned Subnet   : {subnet}.0/24")
report_lines.append(f"Foreign Target   : {dest_ip}:{dest_port}")
report_lines.append(f"uRPF Status      : {urpf_status}")
report_lines.append(f"Active Protocol  : {active_label} (All Open Paths: {', '.join(working_combos)})")
report_lines.append(f"Total Valid IPs  : {len(sorted_ips)} / 254")
report_lines.append("")
report_lines.append("[2. TOP 10 GOLD-IPs - READY FOR TUNNEL CONFIG (INLINE)]")
report_lines.append(gold_inline)
report_lines.append("")
report_lines.append("[3. TOP 10 GOLD-IPs - DETAILED STABILITY METRICS (MTU 1400)]")
report_lines.append(f"{'Rank':<6} {'Spoofed IP':<18} {'Protocol':<12} {'Sent':<6} {'Recv':<6} {'Loss %':<10} {'Avg Ping':<10}")
report_lines.append("-" * 70)
if top_gold:
    for rank, (loss, avg_rtt, recv, sip) in enumerate(top_gold, 1):
        report_lines.append(f"#{rank:<5} {sip:<18} {active_label:<12} 15     {recv:<6} {loss:>5.1f}%     {avg_rtt:>6.1f} ms")
else:
    report_lines.append("No stable GOLD-IPs found.")
report_lines.append("")
report_lines.append("[4. ALL VALID SPOOFABLE IPs - INLINE & LIST]")
report_lines.append("# --- Inline Format ---")
report_lines.append(",".join(sorted_ips) if sorted_ips else "NONE")
report_lines.append("")
report_lines.append("# --- Line-by-Line Format ---")
if sorted_ips:
    for ip in sorted_ips:
        report_lines.append(ip)
else:
    report_lines.append("NONE")
report_lines.append("")

full_report_text = "\n".join(report_lines)
with open(latest_report, 'w', encoding='utf-8') as f:
    f.write(full_report_text)
with open(subnet_report, 'w', encoding='utf-8') as f:
    f.write(full_report_text)

if gold_ips:
    state_payload = {
        "version": ver,
        "dest_ip": dest_ip,
        "dest_port": dest_port,
        "my_ip": my_ip,
        "subnet": subnet,
        "token": token,
        "tx_proto": sel_tx,
        "rx_proto": sel_rx,
        "urpf_status": urpf_status,
        "working_combos": working_combos,
        "all_ips": sorted_ips,
        "gold_ips": gold_ips,
        "last_check": now_str
    }
    with open(state_file, 'w') as f:
        json.dump(state_payload, f, indent=2)

if top_gold:
    print('\033[1;33m╔════════════════════════════════════════════════════════════════════╗\033[0m')
    print(f'\033[1;33m║   [★] TOP 10 GOLD-IPs (MTU 1400 | PROTO: {active_label:<12})            ║\033[0m')
    print('\033[1;33m╚════════════════════════════════════════════════════════════════════╝\033[0m')
    print(f'\033[0;36m{"Rank":<6} {"Spoofed IP":<18} {"Protocol":<12} {"Sent":<6} {"Recv":<6} {"Loss %":<10} {"Avg Ping":<10}\033[0m')
    print('\033[0;90m' + '─' * 70 + '\033[0m')
    for rank, (loss, avg_rtt, recv, sip) in enumerate(top_gold, 1):
        color = '\033[0;32m' if loss <= 5 else ('\033[1;33m' if loss <= 25 else '\033[0;31m')
        print(f'#{rank:<5} {color}{sip:<18}\033[0m {active_label:<12} {count:<6} {recv:<6} {color}{loss:>5.1f}%    \033[0m {avg_rtt:>6.1f} ms')

print('\033[0;36m──────────────────────────────────────────────────────────────────────\033[0m')
print(f' \033[1;37mUnified Latest Report :\033[0m \033[0;32m{latest_report}\033[0m')
print(f' \033[1;37mSubnet Archive Report :\033[0m \033[0;36m{subnet_report}\033[0m')
print('\033[0;36m──────────────────────────────────────────────────────────────────────\033[0m')
if gold_ips:
    print('\n\033[1;37mCopy these GOLD-IPs:\033[0m')
    print(f'\033[1;33m{gold_inline}\033[0m')
EOF

    if [[ -s "$STATE_FILE" ]]; then
        install_background_watchdog
    fi

    if [[ "$FW_ADDED" == "1" ]]; then
        iptables -D INPUT -s "$DEST_IP" -j ACCEPT 2>/dev/null
    fi
}

uninstall_tool() {
    read -p "Are you sure you want to remove SpoofIPChecker & all its files? [y/N]: " CONFIRM
    if [[ "$CONFIRM" =~ ^[Yy]$ ]]; then
        systemctl disable --now sipcheck-reflector.service sipcheck-reflector.socket sipcheck-watchdog.timer sipcheck-watchdog.service sipcheck-tunnel.service 2>/dev/null
        rm -rf "$APP_DIR" "$BIN_LINK" /usr/local/bin/sipcheck-reflector.py /etc/systemd/system/sipcheck-reflector.service /etc/systemd/system/sipcheck-reflector.socket /etc/systemd/system/sipcheck-watchdog.service /etc/systemd/system/sipcheck-watchdog.timer /etc/systemd/system/sipcheck-tunnel.service
        systemctl daemon-reload 2>/dev/null
        echo -e "${GREEN}[✓] SpoofIPChecker folder (${APP_DIR}) and all background services removed.${NC}"
        exit 0
    fi
}

if [[ $# -gt 0 ]]; then
    if [[ "$1" == "--last" || "$1" == "-l" ]]; then
        if [[ -f "$LATEST_REPORT" ]]; then
            cat "$LATEST_REPORT"
        else
            echo -e "${RED}[✘] No report found yet. Run a scan first.${NC}"
        fi
        exit 0
    fi
    get_network_info
    DEST_PORT="19999"
    SECRET_TOKEN="NONE"
    CUSTOM_SUBNET=""
    TX_PROTO="AUTO"
    RX_PROTO="AUTO"
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --scan) DEST_IP="$2"; shift 2 ;;
            --port) DEST_PORT="$2"; shift 2 ;;
            --subnet) CUSTOM_SUBNET="$2"; shift 2 ;;
            --token) SECRET_TOKEN="$2"; shift 2 ;;
            --tx) TX_PROTO=$(echo "$2" | tr '[:lower:]' '[:upper:]'); shift 2 ;;
            --rx) RX_PROTO=$(echo "$2" | tr '[:lower:]' '[:upper:]'); shift 2 ;;
            --help|-h)
                echo "Usage: sipcheck --scan <FOREIGN_IP> [--port 19999] [--tx AUTO|UDP|ICMP|TCP] [--rx AUTO|UDP|ICMP|TCP] [--subnet 1.2.3.0/24] [--token SECRET]"
                echo "       sipcheck --last   (View latest unified scan report)"
                exit 0
                ;;
            *) echo -e "${RED}[✘] Unknown flag: $1${NC}"; exit 1 ;;
        esac
    done
    if [[ -z "$DEST_IP" ]]; then
        echo -e "${RED}[✘] --scan <FOREIGN_IP> is required.${NC}"
        exit 1
    fi
    run_scanner "CLI"
    exit 0
fi

while true; do
    print_banner
    echo -e "  ${GREEN}1)${NC} ${WHITE}Foreign Server${NC}  ${GRAY}- Arm Asymmetric Multi-Proto Reflector${NC}"
    echo -e "  ${CYAN}2)${NC} ${WHITE}Iran Server${NC}     ${GRAY}- One-Click Scan, MTU 1400 & Auto-Watchdog${NC}"
    echo -e "  ${BLUE}3)${NC} ${WHITE}Deploy Tunnel${NC}   ${GRAY}- Asymmetric Multi-IP ICMP Tunnel & Status${NC}"
    echo -e "  ${YELLOW}4)${NC} ${WHITE}Update Tool${NC}     ${GRAY}- Pull Latest Version from GitHub${NC}"
    echo -e "  ${RED}5)${NC} ${WHITE}Uninstall${NC}       ${GRAY}- Stop Services & Remove Tool Folder${NC}"
    echo -e "  ${GRAY}0)${NC} ${WHITE}Exit${NC}"
    echo -e "${CYAN}────────────────────────────────────────────────────────────────${NC}"
    read -p " Select an option [0-5]: " CHOICE

    case $CHOICE in
        1)
            setup_foreign_server
            read -p "Press Enter to return to menu..."
            ;;
        2)
            run_scanner "MENU"
            echo ""
            read -p "Press Enter to return to menu..."
            ;;
        3)
            setup_tunnel_menu
            read -p "Press Enter to return to menu..."
            ;;
        4)
            echo -e "${YELLOW}[*] Updating from GitHub (Current: v${VERSION})...${NC}"
            if curl -fsSL --connect-timeout 5 "${REPO_URL}?t=$(date +%s)" -o "$SCRIPT_PATH"; then
                chmod +x "$SCRIPT_PATH"
                ln -sf "$SCRIPT_PATH" "$BIN_LINK"
                NEW_VER=$(grep -m1 '^VERSION=' "$SCRIPT_PATH" | cut -d'"' -f2)
                echo -e "${GREEN}[✓] Updated successfully to v${NEW_VER:-latest}! Restarting...${NC}"
                sleep 1
                exec "$BIN_LINK"
            else
                echo -e "${RED}[✘] Update failed (No international internet access). Using local offline version.${NC}"
                sleep 2
            fi
            ;;
        5)
            uninstall_tool
            ;;
        0)
            echo -e "${GRAY}Exiting SpoofIPChecker. Type 'sipcheck' anytime to return.${NC}"
            exit 0
            ;;
        *)
            echo -e "${RED}[!] Invalid choice.${NC}"
            sleep 1
            ;;
    esac
done
