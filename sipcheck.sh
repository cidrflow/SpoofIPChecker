#!/bin/bash

# ==============================================================================
#  SpoofIPChecker v0.0.7 - Symmetric Single-Port uRPF & IP Spoofing Scanner
#  Repository: github.com/cidrflow/SpoofIPChecker
# ==============================================================================

VERSION="0.0.7"
APP_DIR="/root/SpoofIPChecker"
SCRIPT_PATH="${APP_DIR}/sipcheck.sh"
BIN_LINK="/usr/local/bin/sipcheck"
REFLECTOR_PATH="${APP_DIR}/sipcheck-reflector.py"
WEB_PATH="${APP_DIR}/sipcheck-web.py"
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
    echo -e " ${WHITE}${BOLD}SpoofIPChecker v${VERSION}${NC} ${GRAY}|${NC} ${CYAN}github.com/cidrflow/SpoofIPChecker${NC}"
    get_network_info
    if systemctl is-active --quiet sipcheck-reflector.socket 2>/dev/null; then
        SVC_STATUS="${GREEN}Reflector Armed${NC}"
    elif systemctl is-active --quiet sipcheck-reflector.service 2>/dev/null; then
        SVC_STATUS="${GREEN}Reflector Armed${NC}"
    else
        SVC_STATUS="${YELLOW}Offline Ready${NC}"
    fi
    if systemctl is-active --quiet sipcheck-web.service 2>/dev/null; then
        WEB_STATUS="${GREEN}Web UI Active${NC}"
    else
        WEB_STATUS="${GRAY}Web UI Off${NC}"
    fi
    echo -e " ${GRAY}Interface:${NC} ${WHITE}${IFACE:-N/A}${NC}   ${GRAY}Local IP:${NC} ${GREEN}${MY_IP:-Unknown}${NC}   ${GRAY}Status:${NC} ${SVC_STATUS} ${GRAY}|${NC} ${WEB_STATUS}"
    echo -e " ${GRAY}Directory:${NC} ${WHITE}${APP_DIR}${NC}   ${GRAY}Command:${NC} ${WHITE}${BOLD}sipcheck${NC}"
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
ExecStart=/usr/bin/python3 ${REFLECTOR_PATH} ${PORT} ${SECRET_TOKEN}
StandardInput=socket
EOF

    systemctl daemon-reload
    systemctl enable --now sipcheck-reflector.socket >/dev/null 2>&1

    if systemctl is-active --quiet sipcheck-reflector.socket; then
        echo -e "${GREEN}[✓] Zero-Idle On-Demand Reflector is ARMED!${NC}"
        echo -e "\n${CYAN}┌──────────────────────────────────────────────────────────────┐${NC}"
        echo -e "${CYAN}│${NC} ${WHITE}Foreign Server Ready (Zero-Resource Idle Mode)${NC}               ${CYAN}│${NC}"
        echo -e "${CYAN}│${NC} ${GRAY}IP Address:${NC} ${GREEN}${MY_IP}${NC}   ${GRAY}UDP Port:${NC} ${GREEN}${PORT}${NC}                     ${CYAN}│${NC}"
        echo -e "${CYAN}│${NC} ${GRAY}Auth Token:${NC} ${YELLOW}${SECRET_TOKEN}${NC}   ${GRAY}Idle Usage:${NC} ${WHITE}0% CPU / 0MB RAM${NC}        ${CYAN}│${NC}"
        echo -e "${CYAN}└──────────────────────────────────────────────────────────────┘${NC}\n"
    else
        echo -e "${RED}[✘] Failed to arm reflector socket. Check: journalctl -u sipcheck-reflector.socket${NC}\n"
    fi
}

setup_web_dashboard() {
    if systemctl is-active --quiet sipcheck-web.service 2>/dev/null; then
        echo -e "${YELLOW}[i] Web Dashboard is currently RUNNING.${NC}"
        read -p "Do you want to STOP it (1) or RECONFIGURE port/password (2)? [1/2]: " WEB_ACT
        if [[ "$WEB_ACT" == "1" ]]; then
            systemctl disable --now sipcheck-web.service >/dev/null 2>&1
            echo -e "${GREEN}[✓] Web Dashboard stopped (0MB RAM usage restored).${NC}"
            return
        fi
    fi

    read -p "Enter Web Dashboard Port [Default: 8085]: " WEB_PORT
    WEB_PORT=${WEB_PORT:-8085}
    read -p "Set Web Password [Default: admin]: " WEB_PASS
    WEB_PASS=${WEB_PASS:-admin}

    if command -v ufw >/dev/null 2>&1 && ufw status | grep -q "Status: active"; then
        ufw allow "${WEB_PORT}/tcp" >/dev/null 2>&1
    fi
    if command -v iptables >/dev/null 2>&1; then
        if ! iptables -C INPUT -p tcp --dport "$WEB_PORT" -j ACCEPT 2>/dev/null; then
            iptables -I INPUT -p tcp --dport "$WEB_PORT" -j ACCEPT 2>/dev/null
        fi
    fi

    cat << 'WEBEOF' > "$WEB_PATH"
import os, sys, json, time, base64, socket, struct, threading, subprocess
from http.server import HTTPServer, BaseHTTPRequestHandler
from socketserver import ThreadingMixIn
from urllib.parse import urlparse, parse_qs

PORT = int(sys.argv[1]) if len(sys.argv) > 1 else 8085
PASSWORD = sys.argv[2] if len(sys.argv) > 2 else "admin"
APP_DIR = "/root/SpoofIPChecker"
PROFILES_FILE = os.path.join(APP_DIR, "profiles.json")
OUT_TXT = os.path.join(APP_DIR, "valid_spoof_ips.txt")
OUT_CSV = os.path.join(APP_DIR, "valid_spoof_ips_inline.txt")
GOLD_TXT = os.path.join(APP_DIR, "GOLD-IP.txt")
GOLD_CSV = os.path.join(APP_DIR, "GOLD-IP_inline.txt")

STATE = {
    "running": False,
    "phase": "Idle",
    "progress": 0,
    "status": "READY",
    "valid_count": 0,
    "gold_list": [],
    "all_ips": [],
    "log": "Ready to scan."
}
LOCK = threading.Lock()

def get_local_info():
    try:
        out = subprocess.check_output("ip -4 route show default | awk '{print $5; exit}'", shell=True).decode().strip()
        if not out:
            out = subprocess.check_output("ip -o -4 addr show up scope global | awk '{print $2; exit}'", shell=True).decode().strip()
        ip = subprocess.check_output(f"ip -o -4 addr show dev {out} | awk '{{print $4}}' | cut -d/ -f1 | head -n1", shell=True).decode().strip()
        return ip, ".".join(ip.split(".")[:3])
    except Exception:
        return "0.0.0.0", "0.0.0"

def checksum(msg):
    s = 0
    for i in range(0, len(msg), 2):
        w = (msg[i] << 8) + (msg[i+1] if i+1 < len(msg) else 0)
        s += w
    s = (s >> 16) + (s & 0xffff)
    s += (s >> 16)
    return ~s & 0xffff

def save_profile(ip, port, token):
    data = []
    if os.path.exists(PROFILES_FILE):
        try:
            with open(PROFILES_FILE) as f:
                data = json.load(f)
        except Exception:
            data = []
    data = [d for d in data if not (d.get('ip') == ip and str(d.get('port')) == str(port))]
    data.insert(0, {'ip': ip, 'port': str(port), 'token': token})
    with open(PROFILES_FILE, 'w') as f:
        json.dump(data[:10], f, indent=2)

def run_full_job(dest_ip, dest_port, token, custom_subnet):
    with LOCK:
        STATE["running"] = True
        STATE["phase"] = "Connecting & Handshake..."
        STATE["progress"] = 5
        STATE["status"] = "SCANNING"
        STATE["gold_list"] = []
        STATE["all_ips"] = []
        STATE["log"] = f"Connecting to {dest_ip}:{dest_port}..."

    my_ip, default_subnet = get_local_info()
    subnet = ".".join(custom_subnet.strip().split(".")[:3]) if custom_subnet.strip() else default_subnet

    try:
        rx = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        rx.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        rx.bind(('0.0.0.0', 0))
        local_port = rx.getsockname()[1]

        rx.settimeout(2.5)
        connected = False
        for _ in range(2):
            try:
                rx.sendto(f'SIP:{token}:HANDSHAKE:{my_ip}:{local_port}'.encode(), (dest_ip, dest_port))
                data, _ = rx.recvfrom(1024)
                if data == b'OK:HANDSHAKE':
                    connected = True
                    break
            except socket.timeout:
                pass

        if not connected:
            with LOCK:
                STATE["running"] = False
                STATE["phase"] = "Connection Failed"
                STATE["status"] = "ERROR"
                STATE["log"] = f"Failed to reach or authenticate with {dest_ip}:{dest_port}."
            rx.close()
            return

        save_profile(dest_ip, dest_port, token)

        raw = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW)
        raw.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)

        def send_spoof(src_ip, seq=None):
            payload = f'SIP:{token}:{src_ip}:{my_ip}:{local_port}' + (f':{seq}' if seq is not None else '')
            payload = payload.encode()
            udp_len = 8 + len(payload)
            udp_hdr = struct.pack('!HHHH', local_port, dest_port, udp_len, 0)
            ip_ihl_ver = (4 << 4) + 5
            ip_tot_len = 20 + udp_len
            ip_hdr = struct.pack('!BBHHHBBH4s4s', ip_ihl_ver, 0, ip_tot_len, 54321, 0, 64, socket.IPPROTO_UDP, 0, socket.inet_aton(src_ip), socket.inet_aton(dest_ip))
            ip_chk = checksum(ip_hdr)
            ip_hdr = struct.pack('!BBHHHBBH4s4s', ip_ihl_ver, 0, ip_tot_len, 54321, 0, 64, socket.IPPROTO_UDP, ip_chk, socket.inet_aton(src_ip), socket.inet_aton(dest_ip))
            raw.sendto(ip_hdr + udp_hdr + payload, (dest_ip, 0))

        valid_ips = set()
        done = False

        def listener():
            rx.settimeout(0.25)
            while not done:
                try:
                    data, _ = rx.recvfrom(1024)
                    if data.startswith(b'OK:'):
                        ip_val = data.decode(errors='ignore').split(':')[1]
                        if ip_val != 'HANDSHAKE':
                            valid_ips.add(ip_val)
                except socket.timeout:
                    pass

        t = threading.Thread(target=listener, daemon=True)
        t.start()

        with LOCK:
            STATE["phase"] = "Scanning /24 Subnet (Pass 1 & 2)..."
            STATE["progress"] = 10

        for p in ['1.1.1.1', '8.8.8.8', '2.144.10.10', '5.52.10.10']:
            send_spoof(p)
            time.sleep(0.01)

        for rnd in (1, 2):
            for i in range(1, 255):
                src = f'{subnet}.{i}'
                if src == my_ip:
                    continue
                send_spoof(src)
                if i % 20 == 0:
                    prog = 10 + int(((rnd - 1) * 254 + i) / 508 * 40)
                    with LOCK:
                        STATE["progress"] = prog
                        STATE["valid_count"] = len(valid_ips)
                        STATE["log"] = f"Sweeping {subnet}.0/24 (Pass {rnd}/2) - Found {len(valid_ips)} IPs..."
                time.sleep(0.004)

        time.sleep(1.5)
        done = True
        t.join(timeout=1)

        sorted_ips = sorted(valid_ips, key=lambda ip: list(map(int, ip.split('.'))))
        with open(OUT_TXT, 'w') as f:
            for ip in sorted_ips:
                f.write(ip + '\n')
        with open(OUT_CSV, 'w') as f:
            f.write(','.join(sorted_ips) + '\n')

        if any(x in valid_ips for x in ['1.1.1.1', '8.8.8.8']):
            tier = "GOLD (Full Spoofing)"
        elif any(x in valid_ips for x in ['2.144.10.10', '5.52.10.10']):
            tier = "NATIONAL (Iran-Wide)"
        elif len(sorted_ips) > 0:
            tier = "SILVER (/24 Subnet)"
        else:
            tier = "LOCKED (Strict uRPF)"

        with LOCK:
            STATE["status"] = tier
            STATE["valid_count"] = len(sorted_ips)
            STATE["all_ips"] = sorted_ips
            STATE["progress"] = 55

        # Audit all valid IPs one by one for GOLD-IPs
        results = []
        total = len(sorted_ips)
        count = 20
        for idx, sip in enumerate(sorted_ips, 1):
            sent_times = {}
            rtts = []
            b_done = False

            def b_worker():
                rx.settimeout(0.15)
                while not b_done:
                    try:
                        data, _ = rx.recvfrom(1024)
                        now = time.time()
                        parts = data.decode(errors='ignore').split(':')
                        if len(parts) == 3 and parts[0] == 'OK' and parts[1] == sip:
                            seq = int(parts[2])
                            if seq in sent_times:
                                rtts.append((now - sent_times[seq]) * 1000.0)
                    except Exception:
                        pass

            bt = threading.Thread(target=b_worker, daemon=True)
            bt.start()

            for seq in range(count):
                sent_times[seq] = time.time()
                send_spoof(sip, seq)
                time.sleep(0.025)

            time.sleep(0.45)
            b_done = True
            bt.join(timeout=1)

            recv = len(rtts)
            loss = round(((count - recv) / count) * 100.0, 1)
            avg_rtt = round((sum(rtts) / recv), 1) if recv > 0 else 9999.0
            results.append({"ip": sip, "sent": count, "recv": recv, "loss": loss, "ping": avg_rtt})

            with LOCK:
                STATE["phase"] = f"Auditing Stability ({idx}/{total}): {sip}"
                STATE["progress"] = 55 + int((idx / max(total, 1)) * 45)
                STATE["log"] = f"Audited {idx}/{total}: {sip} -> Loss {loss}%, Ping {avg_rtt}ms"

        valid_ranked = [r for r in results if r["recv"] > 0]
        valid_ranked.sort(key=lambda x: (x["loss"], x["ping"]))
        top_gold = valid_ranked[:10]
        gold_ips = [r["ip"] for r in top_gold]

        with open(GOLD_TXT, 'w') as f:
            for ip in gold_ips:
                f.write(ip + '\n')
        with open(GOLD_CSV, 'w') as f:
            f.write(','.join(gold_ips) + '\n')

        rx.close()
        raw.close()

        with LOCK:
            STATE["running"] = False
            STATE["phase"] = "Completed"
            STATE["progress"] = 100
            STATE["gold_list"] = top_gold
            STATE["log"] = f"Done! Found {len(sorted_ips)} valid IPs and selected {len(gold_ips)} GOLD-IPs."

    except Exception as e:
        with LOCK:
            STATE["running"] = False
            STATE["phase"] = "Error"
            STATE["status"] = "ERROR"
            STATE["log"] = str(e)

HTML_PAGE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>SpoofIPChecker v0.0.7</title>
<style>
  :root { --bg:#0b1120; --card:#111827; --border:#1f2937; --cyan:#06b6d4; --green:#10b981; --yellow:#f59e0b; --red:#ef4444; --text:#f3f4f6; --muted:#9ca3af; }
  * { box-sizing:border-box; font-family:system-ui,-apple-system,sans-serif; }
  body { background:var(--bg); color:var(--text); margin:0; padding:20px; }
  .container { max-width:960px; margin:0 auto; }
  .header { display:flex; justify-content:space-between; align-items:center; border-bottom:1px solid var(--border); padding-bottom:15px; margin-bottom:20px; flex-wrap:wrap; gap:10px; }
  .logo { font-size:24px; font-weight:800; color:var(--cyan); letter-spacing:2px; }
  .badge { background:#1e293b; padding:6px 12px; border-radius:8px; font-size:13px; border:1px solid var(--border); }
  .card { background:var(--card); border:1px solid var(--border); border-radius:12px; padding:20px; margin-bottom:20px; }
  .grid { display:grid; grid-template-columns:repeat(auto-fit, minmax(200px, 1fr)); gap:12px; }
  label { display:block; font-size:12px; color:var(--muted); margin-bottom:5px; }
  input, select { width:100%; padding:10px 12px; background:#0f172a; border:1px solid #334155; color:#fff; border-radius:8px; font-size:14px; }
  .btn { padding:10px 16px; border:none; border-radius:8px; font-weight:600; cursor:pointer; font-size:14px; transition:0.2s; text-decoration:none; display:inline-block; }
  .btn-primary { background:var(--cyan); color:#000; }
  .btn-primary:hover { opacity:0.9; }
  .btn-primary:disabled { background:#334155; color:#94a3b8; cursor:not-allowed; }
  .btn-green { background:var(--green); color:#000; }
  .btn-yellow { background:var(--yellow); color:#000; }
  .btn-outline { background:#1e293b; color:#fff; border:1px solid #334155; }
  .btn-outline:hover { border-color:var(--cyan); }
  .progress-wrap { background:#0f172a; border-radius:99px; height:14px; overflow:hidden; margin:12px 0; border:1px solid var(--border); }
  .progress-bar { height:100%; background:linear-gradient(90deg, var(--cyan), var(--green)); width:0%; transition:width 0.3s; }
  table { width:100%; border-collapse:collapse; margin-top:10px; font-size:14px; }
  th, td { text-align:left; padding:10px; border-bottom:1px solid var(--border); }
  th { color:var(--cyan); font-size:12px; text-transform:uppercase; }
  .inline-box { background:#0f172a; padding:12px; border-radius:8px; border:1px solid #334155; font-family:monospace; font-size:13px; word-break:break-all; color:var(--yellow); margin-top:10px; }
  .dl-group { display:flex; gap:10px; flex-wrap:wrap; margin-top:15px; }
</style>
</head>
<body>
<div class="container">
  <div class="header">
    <div>
      <div class="logo">SIPCHECK <span style="font-size:13px;color:var(--muted)">v0.0.7</span></div>
      <div style="font-size:12px;color:var(--muted)">Offline uRPF &amp; IP Spoofing Scanner</div>
    </div>
    <div class="badge" id="localInfo">Loading...</div>
  </div>

  <div class="card">
    <div class="grid">
      <div>
        <label>Saved Profiles</label>
        <select id="profileSelect" onchange="applyProfile()">
          <option value="">-- Custom / New Server --</option>
        </select>
      </div>
      <div>
        <label>Foreign Server IP</label>
        <input type="text" id="destIp" placeholder="e.g. 107.172.236.39">
      </div>
      <div>
        <label>UDP Port</label>
        <input type="number" id="destPort" value="19999">
      </div>
      <div>
        <label>Secret Token</label>
        <input type="text" id="secretToken" value="NONE">
      </div>
      <div>
        <label>Target /24 Subnet (Optional)</label>
        <input type="text" id="customSubnet" placeholder="Auto-detect local /24">
      </div>
    </div>
    <div style="margin-top:15px; display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:10px;">
      <button class="btn btn-primary" id="startBtn" onclick="startScan()">Start Full Scan &amp; GOLD-IP Audit</button>
      <div style="font-size:13px; color:var(--muted)" id="logText">Ready.</div>
    </div>
    <div class="progress-wrap"><div class="progress-bar" id="progBar"></div></div>
    <div style="display:flex; justify-content:space-between; font-size:13px;">
      <span>Phase: <strong id="phaseText" style="color:var(--cyan)">Idle</strong></span>
      <span>Status: <strong id="statusText" style="color:var(--green)">READY</strong></span>
      <span>Valid IPs: <strong id="validCount">0</strong></span>
    </div>
  </div>

  <div class="card">
    <div style="display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:10px;">
      <h3 style="margin:0; color:var(--yellow)">Top 10 GOLD-IPs (Lowest Loss &amp; Latency)</h3>
      <button class="btn btn-yellow" onclick="copyGold()">Copy GOLD-IP String</button>
    </div>
    <div class="inline-box" id="goldInline">No GOLD-IPs generated yet.</div>
    <table>
      <thead>
        <tr><th>Rank</th><th>Spoofed IP</th><th>Sent</th><th>Recv</th><th>Packet Loss</th><th>Avg Latency</th></tr>
      </thead>
      <tbody id="goldTable"></tbody>
    </table>

    <div class="dl-group">
      <a class="btn btn-green" href="/download?file=gold_txt">Download GOLD-IP.txt</a>
      <a class="btn btn-outline" href="/download?file=gold_csv">Download GOLD-IP_inline.txt</a>
      <a class="btn btn-outline" href="/download?file=all_txt">Download All Valid IPs (.txt)</a>
      <a class="btn btn-outline" href="/download?file=all_csv">Download All Inline (.txt)</a>
    </div>
  </div>
</div>

<script>
let profiles = [];
async function loadInit() {
  const res = await fetch('/api/init');
  const data = await res.json();
  document.getElementById('localInfo').innerText = `Local IP: ${data.local_ip} | Subnet: ${data.subnet}.0/24`;
  profiles = data.profiles || [];
  const sel = document.getElementById('profileSelect');
  profiles.forEach((p, idx) => {
    const opt = document.createElement('option');
    opt.value = idx;
    opt.text = `${p.ip}:${p.port} (Token: ${p.token || 'NONE'})`;
    sel.appendChild(opt);
  });
  if (profiles.length > 0) {
    sel.value = "0";
    applyProfile();
  }
}
function applyProfile() {
  const idx = document.getElementById('profileSelect').value;
  if (idx === "") return;
  const p = profiles[parseInt(idx)];
  document.getElementById('destIp').value = p.ip;
  document.getElementById('destPort').value = p.port;
  document.getElementById('secretToken').value = p.token || 'NONE';
}
async function startScan() {
  const payload = {
    ip: document.getElementById('destIp').value.trim(),
    port: parseInt(document.getElementById('destPort').value) || 19999,
    token: document.getElementById('secretToken').value.trim() || 'NONE',
    subnet: document.getElementById('customSubnet').value.trim()
  };
  if (!payload.ip) { alert('Please enter Foreign Server IP'); return; }
  await fetch('/api/start', { method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify(payload) });
  pollStatus();
}
function copyGold() {
  const txt = document.getElementById('goldInline').innerText;
  if (!txt || txt.startsWith('No ')) return;
  navigator.clipboard.writeText(txt);
  alert('Copied: ' + txt);
}
async function pollStatus() {
  const res = await fetch('/api/status');
  const st = await res.json();
  document.getElementById('startBtn').disabled = st.running;
  document.getElementById('progBar').style.width = st.progress + '%';
  document.getElementById('phaseText').innerText = st.phase;
  document.getElementById('statusText').innerText = st.status;
  document.getElementById('validCount').innerText = st.valid_count;
  document.getElementById('logText').innerText = st.log;

  if (st.gold_list && st.gold_list.length > 0) {
    document.getElementById('goldInline').innerText = st.gold_list.map(x => x.ip).join(',');
    const tbody = document.getElementById('goldTable');
    tbody.innerHTML = '';
    st.gold_list.forEach((r, i) => {
      const color = r.loss <= 5 ? '#10b981' : (r.loss <= 25 ? '#f59e0b' : '#ef4444');
      tbody.innerHTML += `<tr><td>#${i+1}</td><td style="color:${color};font-weight:bold">${r.ip}</td><td>${r.sent}</td><td>${r.recv}</td><td style="color:${color}">${r.loss}%</td><td>${r.ping} ms</td></tr>`;
    });
  }
  if (st.running) {
    setTimeout(pollStatus, 800);
  }
}
loadInit();
pollStatus();
</script>
</body>
</html>
"""

class ThreadingHTTPServer(ThreadingMixIn, HTTPServer):
    daemon_threads = True

class Handler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        pass

    def check_auth(self):
        auth = self.headers.get('Authorization')
        expected = "Basic " + base64.b64encode(f"admin:{PASSWORD}".encode()).decode()
        if auth != expected:
            self.send_response(401)
            self.send_header('WWW-Authenticate', 'Basic realm="SpoofIPChecker"')
            self.end_headers()
            self.wfile.write(b'Authentication required')
            return False
        return True

    def do_GET(self):
        if not self.check_auth():
            return
        parsed = urlparse(self.path)
        if parsed.path == '/':
            self.send_response(200)
            self.send_header('Content-Type', 'text/html; charset=utf-8')
            self.end_headers()
            self.wfile.write(HTML_PAGE.encode('utf-8'))
        elif parsed.path == '/api/init':
            ip, sub = get_local_info()
            profs = []
            if os.path.exists(PROFILES_FILE):
                try:
                    with open(PROFILES_FILE) as f:
                        profs = json.load(f)
                except Exception:
                    pass
            # Load existing GOLD-IPs if present
            if os.path.exists(GOLD_TXT) and not STATE["gold_list"]:
                try:
                    with open(GOLD_TXT) as f:
                        g_ips = [x.strip() for x in f if x.strip()]
                    STATE["gold_list"] = [{"ip": x, "sent": "-", "recv": "-", "loss": 0, "ping": "-"} for x in g_ips]
                except Exception:
                    pass
            self.send_response(200)
            self.send_header('Content-Type', 'application/json')
            self.end_headers()
            self.wfile.write(json.dumps({"local_ip": ip, "subnet": sub, "profiles": profs}).encode())
        elif parsed.path == '/api/status':
            with LOCK:
                data = json.dumps(STATE)
            self.send_response(200)
            self.send_header('Content-Type', 'application/json')
            self.end_headers()
            self.wfile.write(data.encode())
        elif parsed.path == '/download':
            qs = parse_qs(parsed.query)
            ftype = qs.get('file', [''])[0]
            mapping = {
                'gold_txt': (GOLD_TXT, 'GOLD-IP.txt'),
                'gold_csv': (GOLD_CSV, 'GOLD-IP_inline.txt'),
                'all_txt': (OUT_TXT, 'valid_spoof_ips.txt'),
                'all_csv': (OUT_CSV, 'valid_spoof_ips_inline.txt')
            }
            if ftype in mapping and os.path.exists(mapping[ftype][0]):
                fpath, fname = mapping[ftype]
                with open(fpath, 'rb') as f:
                    content = f.read()
                self.send_response(200)
                self.send_header('Content-Type', 'text/plain; charset=utf-8')
                self.send_header('Content-Disposition', f'attachment; filename="{fname}"')
                self.end_headers()
                self.wfile.write(content)
            else:
                self.send_response(404)
                self.end_headers()
                self.wfile.write(b'File not found. Run a scan first.')
        else:
            self.send_response(404)
            self.end_headers()

    def do_POST(self):
        if not self.check_auth():
            return
        if self.path == '/api/start':
            length = int(self.headers.get('Content-Length', 0))
            body = json.loads(self.rfile.read(length).decode())
            with LOCK:
                if STATE["running"]:
                    self.send_response(409)
                    self.end_headers()
                    return
            t = threading.Thread(
                target=run_full_job,
                args=(body.get('ip'), int(body.get('port', 19999)), body.get('token', 'NONE'), body.get('subnet', '')),
                daemon=True
            )
            t.start()
            self.send_response(200)
            self.send_header('Content-Type', 'application/json')
            self.end_headers()
            self.wfile.write(b'{"ok":true}')

if __name__ == '__main__':
    server = ThreadingHTTPServer(('0.0.0.0', PORT), Handler)
    server.serve_forever()
WEBEOF

    cat <<EOF > /etc/systemd/system/sipcheck-web.service
[Unit]
Description=SpoofIPChecker v${VERSION} Web Dashboard
After=network.target

[Service]
Type=simple
WorkingDirectory=${APP_DIR}
ExecStart=/usr/bin/python3 ${WEB_PATH} ${WEB_PORT} ${WEB_PASS}
Restart=on-failure

[Install]
WantedBy=multi-user.target
EOF

    systemctl daemon-reload
    systemctl enable --now sipcheck-web.service >/dev/null 2>&1

    if systemctl is-active --quiet sipcheck-web.service; then
        echo -e "\n${GREEN}[✓] Web Dashboard is LIVE!${NC}"
        echo -e "${CYAN}┌──────────────────────────────────────────────────────────────┐${NC}"
        echo -e "${CYAN}│${NC} ${WHITE}URL     :${NC} ${GREEN}http://${MY_IP}:${WEB_PORT}${NC}"
        echo -e "${CYAN}│${NC} ${WHITE}Username:${NC} ${YELLOW}admin${NC}   ${WHITE}Password:${NC} ${YELLOW}${WEB_PASS}${NC}"
        echo -e "${CYAN}└──────────────────────────────────────────────────────────────┘${NC}\n"
    else
        echo -e "${RED}[✘] Failed to start Web Dashboard.${NC}\n"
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
    read -p "Enter Target UDP Port [Default: 19999]: " INPUT_PORT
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

run_burst_stability() {
    local B_IP="$1"
    local B_PORT="$2"
    local B_TOKEN="$3"
    local OUT_TXT="${APP_DIR}/valid_spoof_ips.txt"
    local GOLD_TXT="${APP_DIR}/GOLD-IP.txt"
    local GOLD_CSV="${APP_DIR}/GOLD-IP_inline.txt"

    if [[ ! -s "$OUT_TXT" ]]; then
        echo -e "${RED}[✘] No clean spoof IPs found in $OUT_TXT. Run a scan first.${NC}"
        return
    fi

    if [[ -z "$B_IP" ]]; then
        select_or_enter_profile
        B_IP="$DEST_IP"
        B_PORT="$DEST_PORT"
        B_TOKEN="$SECRET_TOKEN"
    fi

    if [[ -z "$B_IP" ]]; then
        return
    fi

    echo -e "\n${YELLOW}[*] Auditing ALL clean IPs one-by-one to extract top GOLD-IPs...${NC}"
    python3 - "$B_IP" "$B_PORT" "$MY_IP" "$B_TOKEN" "$OUT_TXT" "$GOLD_TXT" "$GOLD_CSV" << 'EOF'
import socket, struct, time, threading, sys

dest_ip = sys.argv[1]
dest_port = int(sys.argv[2])
my_ip = sys.argv[3]
token = sys.argv[4]
out_txt = sys.argv[5]
gold_txt = sys.argv[6]
gold_csv = sys.argv[7]

with open(out_txt) as f:
    ips = [line.strip() for line in f if line.strip()]

if not ips:
    sys.exit(0)

rx = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
rx.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
rx.bind(('0.0.0.0', 0))
local_port = rx.getsockname()[1]

raw = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW)
raw.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)

def checksum(msg):
    s = 0
    for i in range(0, len(msg), 2):
        w = (msg[i] << 8) + (msg[i+1] if i+1 < len(msg) else 0)
        s += w
    s = (s >> 16) + (s & 0xffff)
    s += (s >> 16)
    return ~s & 0xffff

def send_pkt(src_ip, seq):
    payload = f'SIP:{token}:{src_ip}:{my_ip}:{local_port}:{seq}'.encode()
    udp_len = 8 + len(payload)
    udp_hdr = struct.pack('!HHHH', local_port, dest_port, udp_len, 0)
    ip_ihl_ver = (4 << 4) + 5
    ip_tot_len = 20 + udp_len
    ip_hdr = struct.pack('!BBHHHBBH4s4s', ip_ihl_ver, 0, ip_tot_len, 54321, 0, 64, socket.IPPROTO_UDP, 0, socket.inet_aton(src_ip), socket.inet_aton(dest_ip))
    ip_chk = checksum(ip_hdr)
    ip_hdr = struct.pack('!BBHHHBBH4s4s', ip_ihl_ver, 0, ip_tot_len, 54321, 0, 64, socket.IPPROTO_UDP, ip_chk, socket.inet_aton(src_ip), socket.inet_aton(dest_ip))
    raw.sendto(ip_hdr + udp_hdr + payload, (dest_ip, 0))

total = len(ips)
count = 20
results = []

for idx, sip in enumerate(ips, 1):
    sent_times = {}
    rtts = []
    done = False

    def rx_worker():
        rx.settimeout(0.15)
        while not done:
            try:
                data, _ = rx.recvfrom(1024)
                now = time.time()
                parts = data.decode(errors='ignore').split(':')
                if len(parts) == 3 and parts[0] == 'OK' and parts[1] == sip:
                    seq = int(parts[2])
                    if seq in sent_times:
                        rtts.append((now - sent_times[seq]) * 1000.0)
            except Exception:
                pass

    t = threading.Thread(target=rx_worker, daemon=True)
    t.start()

    for seq in range(count):
        sent_times[seq] = time.time()
        send_pkt(sip, seq)
        time.sleep(0.025)

    time.sleep(0.45)
    done = True
    t.join(timeout=1)

    recv = len(rtts)
    loss = ((count - recv) / count) * 100.0
    avg_rtt = (sum(rtts) / recv) if recv > 0 else 9999.0
    results.append((loss, avg_rtt, recv, sip))

    pct = int((idx / total) * 100)
    bar = '█' * (pct // 5) + '░' * (20 - (pct // 5))
    sys.stdout.write(f'\r      \033[0;36m[{bar}] {pct}%\033[0m  Audited: \033[0;32m{idx}/{total}\033[0m ({sip})   ')
    sys.stdout.flush()

print('\n')
rx.close()
raw.close()

valid_ranked = [r for r in results if r[2] > 0]
valid_ranked.sort(key=lambda x: (x[0], x[1]))

top_gold = valid_ranked[:10]
gold_ips = [r[3] for r in top_gold]

with open(gold_txt, 'w') as f:
    for ip in gold_ips:
        f.write(ip + '\n')

with open(gold_csv, 'w') as f:
    f.write(','.join(gold_ips) + '\n')

print('\033[1;33m╔══════════════════════════════════════════════════════════════╗\033[0m')
print('\033[1;33m║          [★] TOP 10 GOLD-IPs SELECTED FOR TUNNELING          ║\033[0m')
print('\033[1;33m╚══════════════════════════════════════════════════════════════╝\033[0m')
print(f'\033[0;36m{"Rank":<6} {"Spoofed IP":<18} {"Sent":<7} {"Recv":<7} {"Loss %":<10} {"Avg Ping":<10}\033[0m')
print('\033[0;90m' + '─' * 62 + '\033[0m')

for rank, (loss, avg_rtt, recv, sip) in enumerate(top_gold, 1):
    color = '\033[0;32m' if loss <= 5 else ('\033[1;33m' if loss <= 25 else '\033[0;31m')
    print(f'#{rank:<5} {color}{sip:<18}\033[0m {count:<7} {recv:<7} {color}{loss:>5.1f}%    \033[0m {avg_rtt:>6.1f} ms')

print('\033[0;36m────────────────────────────────────────────────────────────────\033[0m')
print(f' \033[1;37mGOLD-IP Line File  :\033[0m \033[0;32m{gold_txt}\033[0m')
print(f' \033[1;37mGOLD-IP Inline File:\033[0m \033[0;32m{gold_csv}\033[0m')
print('\033[0;36m────────────────────────────────────────────────────────────────\033[0m')
if gold_ips:
    print('\033[0;90m[Tip] Ready-to-use GOLD-IP string for your tunnel config:\033[0m')
    print(f'\033[1;33m{",".join(gold_ips)}\033[0m')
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
        read -p "Enter Target /24 Subnet to Scan (e.g. 1.2.3.0/24): " CUSTOM_SUBNET
    fi

    if [[ -n "$CUSTOM_SUBNET" ]]; then
        SCAN_SUBNET=$(echo "$CUSTOM_SUBNET" | cut -d. -f1-3)
    else
        SCAN_SUBNET="$SUBNET"
    fi

    OUT_TXT="${APP_DIR}/valid_spoof_ips.txt"
    OUT_CSV="${APP_DIR}/valid_spoof_ips_inline.txt"

    echo -e "\n${CYAN}┌──────────────────────────────────────────────────────────────┐${NC}"
    echo -e "${CYAN}│${NC} ${WHITE}Source IP :${NC} ${GREEN}$MY_IP${NC}"
    echo -e "${CYAN}│${NC} ${WHITE}Scan Range:${NC} ${GREEN}${SCAN_SUBNET}.1 - ${SCAN_SUBNET}.254${NC}"
    echo -e "${CYAN}│${NC} ${WHITE}Target    :${NC} ${GREEN}$DEST_IP:$DEST_PORT (Token: $SECRET_TOKEN)${NC}"
    echo -e "${CYAN}└──────────────────────────────────────────────────────────────┘${NC}\n"

    python3 - "$DEST_IP" "$DEST_PORT" "$MY_IP" "$SCAN_SUBNET" "$SECRET_TOKEN" "$OUT_TXT" "$OUT_CSV" << 'EOF'
import socket, struct, time, threading, sys

dest_ip = sys.argv[1]
dest_port = int(sys.argv[2])
my_ip = sys.argv[3]
subnet = sys.argv[4]
token = sys.argv[5]
out_txt = sys.argv[6]
out_csv = sys.argv[7]

valid_ips = set()
done = False

rx = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
rx.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
rx.bind(('0.0.0.0', 0))
local_port = rx.getsockname()[1]

sys.stdout.write('\033[0;90m[*] Waking up & authenticating with Foreign Reflector... \033[0m')
sys.stdout.flush()
rx.settimeout(2.5)
connected = False
for _ in range(2):
    try:
        rx.sendto(f'SIP:{token}:HANDSHAKE:{my_ip}:{local_port}'.encode(), (dest_ip, dest_port))
        data, _ = rx.recvfrom(1024)
        if data == b'OK:HANDSHAKE':
            connected = True
            break
    except socket.timeout:
        pass

if not connected:
    print('\033[0;31mFAILED!\033[0m')
    print(f'\n\033[0;31m[✘] Cannot reach or authenticate with {dest_ip}:{dest_port}!\033[0m')
    print('\033[1;33m[!] Checklist to fix:\033[0m')
    print(f'    1. Run sipcheck on {dest_ip} and select Option 1 with port {dest_port}.')
    print(f'    2. Verify Secret Token matches ({token}).')
    print(f'    3. Allow UDP port {dest_port} in Foreign Server cloud panel.')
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
        payload = f'SIP:{token}:{src_ip}:{my_ip}:{local_port}'.encode()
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
print(f' \033[1;37mAll Valid IPs File   :\033[0m \033[0;36m{out_txt}\033[0m')
print(f' \033[1;37mAll Valid Inline File:\033[0m \033[0;36m{out_csv}\033[0m')
print('\033[0;36m────────────────────────────────────────────────────────────────\033[0m')

if sorted_ips:
    for idx in range(0, len(sorted_ips), 4):
        row = sorted_ips[idx:idx+4]
        print('  ' + ''.join(f'\033[0;32m{ip:<18}\033[0m' for ip in row))
    print('\033[0;36m────────────────────────────────────────────────────────────────\033[0m')
EOF

    if [[ -s "$OUT_TXT" ]]; then
        run_burst_stability "$DEST_IP" "$DEST_PORT" "$SECRET_TOKEN"
    fi
}

uninstall_tool() {
    read -p "Are you sure you want to remove SpoofIPChecker & all its files? [y/N]: " CONFIRM
    if [[ "$CONFIRM" =~ ^[Yy]$ ]]; then
        systemctl disable --now sipcheck-reflector.service sipcheck-reflector.socket sipcheck-web.service 2>/dev/null
        rm -rf "$APP_DIR" "$BIN_LINK" /usr/local/bin/sipcheck-reflector.py /etc/systemd/system/sipcheck-reflector.service /etc/systemd/system/sipcheck-reflector.socket /etc/systemd/system/sipcheck-web.service
        systemctl daemon-reload 2>/dev/null
        echo -e "${GREEN}[✓] SpoofIPChecker folder (${APP_DIR}) and all services completely removed.${NC}"
        exit 0
    fi
}

if [[ $# -gt 0 ]]; then
    get_network_info
    DEST_PORT="19999"
    SECRET_TOKEN="NONE"
    CUSTOM_SUBNET=""
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --scan) DEST_IP="$2"; shift 2 ;;
            --port) DEST_PORT="$2"; shift 2 ;;
            --subnet) CUSTOM_SUBNET="$2"; shift 2 ;;
            --token) SECRET_TOKEN="$2"; shift 2 ;;
            --help|-h)
                echo "Usage: sipcheck --scan <FOREIGN_IP> [--port 19999] [--subnet 1.2.3.0/24] [--token SECRET]"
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
    echo -e "  ${GREEN}1)${NC} ${WHITE}Foreign Server${NC}  ${GRAY}- Arm Zero-Idle Reflector & Auto-Firewall${NC}"
    echo -e "  ${CYAN}2)${NC} ${WHITE}Iran Server${NC}     ${GRAY}- Auto-Scan, Audit All IPs & Save GOLD-IP${NC}"
    echo -e "  ${BLUE}3)${NC} ${WHITE}Audit & GOLD-IP${NC} ${GRAY}- Re-Audit Saved IPs & Rebuild GOLD-IP File${NC}"
    echo -e "  ${WHITE}4)${NC} ${CYAN}Web Dashboard${NC}   ${GRAY}- Start/Stop Web UI with File Downloads${NC}"
    echo -e "  ${YELLOW}5)${NC} ${WHITE}Update Tool${NC}     ${GRAY}- Pull Latest Version from GitHub${NC}"
    echo -e "  ${RED}6)${NC} ${WHITE}Uninstall${NC}       ${GRAY}- Stop Services & Remove Tool Folder${NC}"
    echo -e "  ${GRAY}0)${NC} ${WHITE}Exit${NC}"
    echo -e "${CYAN}────────────────────────────────────────────────────────────────${NC}"
    read -p " Select an option [0-6]: " CHOICE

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
            run_burst_stability "" "" ""
            echo ""
            read -p "Press Enter to return to menu..."
            ;;
        4)
            setup_web_dashboard
            read -p "Press Enter to return to menu..."
            ;;
        5)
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
        6)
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
