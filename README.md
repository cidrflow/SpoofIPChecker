# SpoofIPChecker (`sipcheck.sh`)

A fast, lightweight Bash utility to test datacenter **uRPF (Unicast Reverse Path Forwarding)** filtering and discover valid spoofable IPs across a `/24` subnet for UDP Spoof tunnel setups.

---

## Features
- **Ultra-Fast Scanning:** Scans an entire `/24` subnet in under **4 seconds**.
- **Zero-Config Network Detection:** Automatically detects the local server IP, active network interface, and `/24` subnet range.
- **Automated uRPF Tier Classification:**
  - **GOLD:** No uRPF filtering enabled (arbitrary source IP spoofing allowed).
  - **SILVER:** Subnet-level spoofing allowed (unallocated IPs within the local `/24` subnet pass through).
  - **LOCKED:** Strict uRPF filtering enabled (all spoofed packets are dropped at the router).
- **Clean Output:** Automatically sorts, deduplicates, and saves valid spoofable IPs to `/root/valid_spoof_ips.txt`.

---

## Usage

### 1. Receiver / Listener Server (Destination)
Run the following command on your destination server and select option **`1`**:

```bash

bash <(curl -Ls [https://raw.githubusercontent.com/cidrflow/SpoofIPChecker/main/sipcheck.sh](https://raw.githubusercontent.com/cidrflow/SpoofIPChecker/main/sipcheck.sh))
