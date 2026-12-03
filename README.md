# Suricata & Zeek IDS Guide

A beginner-friendly guide to network intrusion detection with **Suricata** and **Zeek**: what each tool does, how they differ, how to install and configure them, and how to read their output.

---

## Table of Contents
1. [What is a network IDS](#what-is-a-network-ids)
2. [Suricata vs Zeek](#suricata-vs-zeek)
3. [Suricata](#suricata)
4. [Zeek](#zeek)
5. [Running both together](#running-both-together)
6. [Reading the output](#reading-the-output)
7. [Tuning and false positives](#tuning-and-false-positives)
8. [Performance tips](#performance-tips)
9. [Useful queries](#useful-queries)

---

## What is a network IDS

A Network Intrusion Detection System watches packets on an interface and reports suspicious activity.

| Type | How it detects | Example |
|---|---|---|
| Signature-based | Matches known patterns | "ET SCAN Nmap User-Agent" |
| Anomaly / behaviour | Looks for unusual behaviour | Port scan, beaconing, DNS tunnelling |
| Protocol analysis | Parses protocols and logs metadata | Every TLS server name, every DNS query |

IDS = **detect and alert**. IPS = **detect and block** (inline). Both Suricata and Zeek are usually run as IDS.

## Suricata vs Zeek

| | Suricata | Zeek |
|---|---|---|
| Main job | Signature alerts | Network metadata and scripted detection |
| Rules / logic | Snort-compatible rules (`.rules`) | Zeek scripting language |
| Output | `eve.json` (one JSON event per line) | Many logs: `conn.log`, `dns.log`, `ssl.log`, `notice.log` ... |
| Strength | Known threats, CVE exploits, malware C2 | Investigation, hunting, "what happened" |
| Can block | Yes (IPS mode) | No |

They complement each other: Suricata tells you **"this matched a bad signature"**, Zeek tells you **"here is everything that host did"**.

## Suricata

### Install (Ubuntu)
```bash
sudo add-apt-repository ppa:oisf/suricata-stable
sudo apt install suricata
sudo suricata-update            # downloads Emerging Threats Open rules
```

### Key settings in `/etc/suricata/suricata.yaml`
```yaml
vars:
  address-groups:
    HOME_NET: "[10.0.0.0/8,192.168.0.0/16,172.16.0.0/12]"

af-packet:
  - interface: eth0
    cluster-type: cluster_flow

outputs:
  - eve-log:
      enabled: yes
      filename: eve.json
      types:
        - alert
        - dns
        - tls
        - flow
```

Set `HOME_NET` correctly. Many rules depend on the direction `$EXTERNAL_NET -> $HOME_NET`.

### Rule anatomy
```
alert tcp $EXTERNAL_NET any -> $HOME_NET 22 (msg:"Possible SSH brute force"; \
  flow:to_server; threshold:type both, track by_src, count 5, seconds 60; \
  classtype:attempted-admin; sid:1000001; rev:1;)
```

| Part | Meaning |
|---|---|
| `alert` | Action (`alert`, `drop`, `pass`, `reject`) |
| `tcp $EXTERNAL_NET any -> $HOME_NET 22` | Protocol, source, direction, destination |
| `msg` | Text shown in the alert |
| `flow` | Direction / state of the connection |
| `threshold` | Rate-based triggering |
| `sid` | Unique rule ID (use 1000000+ for your own rules) |

### Useful commands
```bash
sudo suricata -T -c /etc/suricata/suricata.yaml   # test config
sudo suricata-update && sudo systemctl reload suricata
sudo tail -f /var/log/suricata/eve.json | jq 'select(.event_type=="alert")'
```

## Zeek

### Install
```bash
sudo apt install zeek     # or the official OBS packages
```

### Run on an interface
```bash
sudo zeek -i eth0 local
```
or with `zeekctl` for a persistent deployment:
```bash
sudo zeekctl deploy
```

### Main logs
| Log | Contents |
|---|---|
| `conn.log` | Every connection: who, where, how long, how many bytes |
| `dns.log` | Every DNS query and answer |
| `ssl.log` | TLS version, cipher, server name (SNI), certificate |
| `http.log` | HTTP method, host, URI, user agent |
| `notice.log` | Things Zeek scripts flagged as interesting |
| `weird.log` | Protocol violations and oddities |

### Notices
Zeek scripts raise **notices** for detected behaviour, for example:
- `Scan::Port_Scan` / `Scan::Address_Scan`
- `SSL::Invalid_Server_Cert`
- `SSH::Password_Guessing`

Notices-only mode (disable most logs, keep `notice.log`) is a good option on small machines.

## Running both together

- Point both at the same interface (or a mirror/SPAN port).
- Give each its own CPU core if possible.
- Store logs on fast disk, or in RAM (tmpfs) with regular rotation/archiving if disk writes are a concern.
- Forward alerts somewhere you will actually see them: SIEM, email, chat webhook.

## Reading the output

Example Suricata alert (trimmed):
```json
{
  "timestamp": "2026-01-01T12:00:00.000000+0000",
  "event_type": "alert",
  "src_ip": "198.51.100.23",
  "dest_port": 22,
  "proto": "TCP",
  "alert": {
    "signature": "ET SCAN Potential SSH Scan",
    "category": "Attempted Information Leak",
    "severity": 2
  }
}
```

Severity: **1 = high**, 2 = medium, 3 = low.

Example Zeek `conn.log` fields: `ts uid id.orig_h id.orig_p id.resp_h id.resp_p proto service duration orig_bytes resp_bytes conn_state`.

`conn_state` values worth knowing: `S0` (SYN, no reply = scan), `REJ` (rejected), `SF` (normal complete), `RSTO` / `RSTR` (reset).

## Tuning and false positives

- Disable noisy rules in `/etc/suricata/disable.conf`, then run `suricata-update`.
- Use `threshold.config` to suppress repeats:
  ```
  suppress gen_id 1, sig_id 2210045
  ```
- Never tune by deleting whole categories you don't understand: read the rule first.
- Keep a list of every suppression and why.

## Performance tips

- Watch `capture.kernel_drops` in Suricata's `stats.log`. Drops = missed traffic.
- Zeek reports capture loss in `capture_loss.log`. High loss is often caused by something else on the host (for example rate limiting or CPU starvation), not Zeek itself.
- Use `af-packet` with multiple threads for higher throughput.
- On small VPS hosts, limit outputs to what you actually read.

## Useful queries

Top alert signatures:
```bash
jq -r 'select(.event_type=="alert") | .alert.signature' eve.json | sort | uniq -c | sort -rn | head
```

Top talkers by source IP:
```bash
jq -r 'select(.event_type=="alert") | .src_ip' eve.json | sort | uniq -c | sort -rn | head
```

All TLS server names seen:
```bash
zeek-cut server_name < ssl.log | sort | uniq -c | sort -rn | head
```

Connections that never completed (scans):
```bash
zeek-cut id.orig_h conn_state < conn.log | awk '$2=="S0"' | sort | uniq -c | sort -rn | head
```

---

## References
- https://suricata.io/ and https://docs.suricata.io/
- https://zeek.org/ and https://docs.zeek.org/
- Emerging Threats Open rules: https://rules.emergingthreats.net/
