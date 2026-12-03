# SpoofIPChecker (`sipcheck`) `v0.0.5`

A lightweight, **100% offline-ready** uRPF (Unicast Reverse Path Forwarding) analyzer and subnet IP spoofing scanner built for Linux network diagnostics and crisis-resilient tunneling.

```text
 ███████╗██╗██████╗  ██████╗██╗  ██╗███████╗ ██████╗██╗  ██╗
 ██╔════╝██║██╔══██╗██╔════╝██║  ██║██╔════╝██╔════╝██║ ██╔╝
 ███████╗██║██████╔╝██║     ███████║█████╗  ██║     █████╔╝ 
 ╚════██║██║██╔═══╝ ██║     ██╔══██║██╔══╝  ██║     ██╔═██╗ 
 ███████║██║██║     ╚██████╗██║  ██║███████╗╚██████╗██║  ██╗
 ╚══════╝╚═╝╚═╝      ╚═════╝╚═╝  ╚═╝╚══════╝ ╚═════╝╚═╝  ╚═╝
After installation, type sipcheck anytime in the terminal to return to the interactive menu.

Usage Guide
1. Foreign Server Setup
Run sipcheck and select 1) Foreign Server.

Choose a UDP port (default: 19999) and an optional Secret Token.

The tool automatically configures UFW/iptables rules and arms the zero-idle background socket. No Ctrl+C or open SSH session is required.

2. Iran Server Scan & Burst Stability Test
Run sipcheck and select 2) Iran Server.

Select a saved server profile or enter your Foreign Server IP, Port, and Token.

Clean spoofable IPs are displayed in a grid, tested for 50-packet stability, and exported automatically to:

/root/valid_spoof_ips.txt (Line-by-line list)

/root/valid_spoof_ips_inline.txt (Comma-separated string)

3. Non-Interactive CLI Mode
sipcheck --scan <FOREIGN_IP> --port 19999 --token <SECRET> --burst
متن کامل فایل **`README.md`** هماهنگ با نسخه **`v0.0.5`** آماده است؛ کل کادر زیر را مستقیماً در فایل `README.md` مخزن گیت‌هاب جایگزین کن:

```markdown
# SpoofIPChecker (`sipcheck`) `v0.0.5`

A lightweight, **100% offline-ready** uRPF (Unicast Reverse Path Forwarding) analyzer and subnet IP spoofing scanner built for Linux network diagnostics and crisis-resilient tunneling.

```text
 ███████╗██╗██████╗  ██████╗██╗  ██╗███████╗ ██████╗██╗  ██╗
 ██╔════╝██║██╔══██╗██╔════╝██║  ██║██╔════╝██╔════╝██║ ██╔╝
 ███████╗██║██████╔╝██║     ███████║█████╗  ██║     █████╔╝ 
 ╚════██║██║██╔═══╝ ██║     ██╔══██║██╔══╝  ██║     ██╔═██╗ 
 ███████║██║██║     ╚██████╗██║  ██║███████╗╚██████╗██║  ██╗
 ╚══════╝╚═╝╚═╝      ╚═════╝╚═╝  ╚═╝╚══════╝ ╚═════╝╚═╝  ╚═╝

```

## Key Features

* **Symmetric Single-Port Architecture:** Traverses stateful firewalls and strict NATs without requiring secondary return ports.
* **Zero-Idle On-Demand Reflector (`systemd` socket activation):** Consumes **0% CPU and 0 MB RAM** on the foreign server until a scan packet arrives.
* **100% Offline Execution:** Zero external internet calls required after installation—operates cleanly under national intranet / blackout conditions.
* **50-Packet Burst Stability & Latency Test:** Validates real-world packet loss (%) and average RTT (ms) on discovered IPs to detect upstream rate-limiting.
* **Token Authentication & Saved Profiles:** Protects your reflector with an optional secret key and remembers your foreign server endpoints.
* **CLI Automation Flags:** Run headlessly in scripts or cronjobs.

---

## Quick Installation

Run as `root` on both your **Foreign Server** and **Iran Server**:

```bash
bash <(curl -fsSL "https://raw.githubusercontent.com/cidrflow/SpoofIPChecker/main/sipcheck.sh?t=$(date +%s)")

```

After installation, type **`sipcheck`** anytime in the terminal to return to the interactive menu.

---

## Usage Guide

### 1. Foreign Server Setup

1. Run `sipcheck` and select **`1) Foreign Server`**.
2. Choose a UDP port (default: `19999`) and an optional **Secret Token**.
3. The tool automatically configures UFW/iptables rules and arms the zero-idle background socket. No `Ctrl+C` or open SSH session is required.

### 2. Iran Server Scan & Burst Stability Test

1. Run `sipcheck` and select **`2) Iran Server`**.
2. Select a saved server profile or enter your Foreign Server IP, Port, and Token.
3. Clean spoofable IPs are displayed in a grid, tested for 50-packet stability, and exported automatically to:
* `/root/valid_spoof_ips.txt` (Line-by-line list)
* `/root/valid_spoof_ips_inline.txt` (Comma-separated string)



### 3. Non-Interactive CLI Mode

```bash
sipcheck --scan <FOREIGN_IP> --port 19999 --token <SECRET> --burst

```

---

## Status Classification

| Status | Meaning |
| --- | --- |
| **GOLD** | No uRPF filtering detected — arbitrary global IP spoofing is allowed. |
| **NATIONAL** | National-level IP spoofing is allowed across domestic ranges. |
| **SILVER** | Local `/24` subnet IP spoofing is allowed. |
| **LOCKED** | Strict uRPF is enforced by the datacenter upstream router. |

```

```
