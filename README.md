
# soc-agent-investigations
# 🔴 Incident Response Report — INC-367047
### XorDDoS / .diicot Cryptominer Compromise
**Target Machine:** `dugglescript-linux`  
**Incident ID:** `INC-367047`  
**Date Detected:** 2026-05-05 03:52 UTC  
**Analyst:** Sakho Aboubacar  
**Method:** AI-Assisted SOC Agent (Python + GPT-4o + Azure Sentinel)  
**Severity:** 🔴 Critical  

---

## 🧠 How This Incident Was Found

This incident was discovered **autonomously by an AI-powered SOC agent** I built from scratch during my first week of studying Python and Agentic AI for cybersecurity.

The agent connected to a live Azure Sentinel environment (1,800-student Cyber Range), ingested 30 real security alerts across three Sentinel tables, performed AI triage on each alert, correlated them into attack chains, and flagged `INC-367047` as Critical — all in under 3 minutes for $0.077 in API costs.

When I drilled into the incident using a targeted deep dive agent, I found an active compromise with:
- **976 defense evasion events**
- **138 persistence mechanism events**
- **1,257 total forensic events** across 6 query categories

I reported the incident to management immediately.

> *"This is what an AI SOC agent looks like in production — not a demo, not simulated data, a real compromised machine found on day one."*

---

## 📋 Executive Summary

A Linux system (`dugglescript-linux`) was compromised by the **XorDDoS/.diicot cryptominer** malware family. The attacker gained root access via SSH brute force from IP `2.57.122.238`, installed a cryptominer, established persistence via cron jobs, and attempted to cover their tracks by deleting bash history, removing malware artifacts, and using `chattr` to manipulate file attributes.

The system was actively being used for **cryptocurrency mining** and potentially **DDoS attack infrastructure**. The attacker's cleanup activity was still in progress at time of detection.

---

## 🔢 Forensic Data Collected

| Category | Events Found |
|----------|-------------|
| Process execution timeline | 50 |
| Network connections | 13 |
| File activity | 50 |
| Logon events | 30 |
| Persistence mechanisms | 138 |
| Defense evasion activity | 976 |
| **Total events** | **1,257** |

---

## ⏱️ Attack Timeline

| Time (UTC) | Event | Significance |
|-----------|-------|-------------|
| 2026-05-04 02:37 | `python3.12 MdeInstallerWrapper.py` executed | Malware installer triggered |
| 2026-05-04 02:59 | SSH connection from `2.57.122.238` | Attacker gained root shell |
| 2026-05-04 03:34 | File deletion in `/tmp/fb-4960` | Payload cleanup begins |
| 2026-05-04 06:13 | Files created in `/var/lib/dpkg/tmp.ci/` | Malware installed as fake package |
| 2026-05-04 07:23 | `wget` connection to `54.154.251.197` | Additional payload download |
| 2026-05-04 22:26 | Last network activity to `168.63.129.16` | C2 beacon |
| 2026-05-05 03:52 | **Agent detected and reported incident** | AI SOC agent flagged campaign |

---

## 🚪 Initial Access

**Technique:** T1110.001 — Brute Force: Password Guessing  
**Vector:** SSH as root from `2.57.122.238`  

The attacker conducted a brute force attack against the root SSH account. Multiple failed login attempts from the same IP preceded the successful login. Root SSH access was enabled on the machine, providing the attacker with immediate full system control upon successful authentication.

---

## ⚙️ Execution

**Technique:** T1059 — Command and Scripting Interpreter  

The malware executed `python3.12` with `MdeInstallerWrapper.py` — a script designed to perform system checks and download additional payloads. The script ran multiple times, indicating automated execution. Bash was used as the primary shell for all attacker commands, spawned directly from `sshd`.

```bash
# Attacker's known cleanup command (from Sentinel logs)
rm -rf .bash_history /root/.bash_history
bash -c "crontab -r ; chattr -iae ~/.ssh/authorized_keys >/dev/null 2>&1 ; \
cd /var/tmp ; rm -rf /dev/shm/.x /dev/shm/rete* /var/tmp/payload \
/tmp/.diicot /tmp/kuak ; chattr -iae /var/tmp/Documents/.diicot ; \
chattr -iae /var/tmp/.update-logs/History"
```

---

## 🔒 Persistence

**Technique:** T1053.003 — Scheduled Task/Job: Cron  

The attacker established persistence through cron jobs executed as root. Evidence of 138 persistence-related events was found in the log data. Cron-based persistence would allow the malware to:
- Survive system reboots
- Re-download the cryptominer if removed
- Re-establish SSH backdoors if closed

---

## 🥷 Defense Evasion

**Technique:** T1070 — Indicator Removal  
**976 evasion events detected** — the highest event count of any category.

| Command | Purpose |
|---------|---------|
| `rm -rf .bash_history` | Erase command history |
| `rm -rf /root/.bash_history` | Erase root history |
| `chattr -iae authorized_keys` | Unlock SSH keys for deletion |
| `rm -rf /dev/shm/.x` | Remove hidden process from shared memory |
| `rm -rf /tmp/.diicot` | Remove cryptominer binary |
| `rm -rf /var/tmp/payload` | Remove dropper payload |
| `crontab -r` | Remove cron persistence (cleanup) |
| `debian-sa1` abuse | Manipulate system accounting logs |

---

## 📡 Command and Control

**Technique:** T1071 — Application Layer Protocol  

The compromised machine communicated with the following external IPs:

| IP Address | Role |
|-----------|------|
| `2.57.122.238` | Initial access — SSH brute force origin |
| `54.154.251.197` | Payload download via `wget` |
| `168.63.129.16` | C2 beacon (last seen activity) |
| `57.150.5.1` | C2 infrastructure |
| `57.150.251.1` | C2 infrastructure |
| `20.209.110.225` | C2 infrastructure |
| `20.209.90.193` | C2 infrastructure |
| `20.209.68.225` | C2 infrastructure |

---

## 💥 Impact Assessment

- **Cryptomining:** CPU resources consumed for unauthorized cryptocurrency mining
- **DDoS capability:** XorDDoS component enables use of machine in DDoS attacks
- **Data exposure:** Root access means all data on the machine was accessible
- **Lateral movement risk:** Compromised machine could be used to pivot to other systems
- **Persistence survived cleanup attempt:** Cron jobs may have survived the attacker's own cleanup

---

## 🔍 Indicators of Compromise (IOCs)

### Malicious IPs
```
2.57.122.238
54.154.251.197
168.63.129.16
57.150.5.1
57.150.251.1
20.209.110.225
20.209.90.193
20.209.68.225
```

### Malicious Files
```
/tmp/.diicot
/tmp/kuak
/var/tmp/payload
/dev/shm/.x
/dev/shm/rete*
/var/tmp/Documents/.diicot
/var/tmp/.update-logs/History
/var/lib/dpkg/tmp.ci/postinst
/var/lib/dpkg/tmp.ci/prerm
```

### Malicious Processes
```
python3.12 (MdeInstallerWrapper.py)
wget (payload download)
bash (attacker shell)
sshd (attacker SSH session)
```

### Malware Family
```
XorDDoS — Linux botnet / DDoS malware
.diicot  — Linux cryptominer
```

---

## 🚨 Containment Steps (Immediate)

1. **Block all C2 IPs** at network perimeter firewall immediately
2. **Isolate `dugglescript-linux`** from the network
3. **Terminate suspicious processes** — `python3.12`, `wget`, `curl`
4. **Disable root SSH access** temporarily
5. **Revoke and rotate** all SSH keys on the machine
6. **Check neighboring machines** for lateral movement indicators

---

## 🔧 Remediation Steps

1. **Reset all passwords** — especially root and privileged accounts
2. **Audit and remove** all unauthorized cron jobs (`crontab -l` as root)
3. **Scan for remaining malware** using a clean bootable environment
4. **Reinstall the operating system** — compromise depth makes clean removal unreliable
5. **Apply all security patches** before bringing machine back online
6. **Implement SSH hardening:**
   - Disable root login (`PermitRootLogin no`)
   - Use key-based authentication only
   - Enable fail2ban or equivalent brute force protection
7. **Deploy file integrity monitoring** on critical paths

---

## 📖 Lessons Learned

| Gap | Recommendation |
|-----|---------------|
| Root SSH enabled | Disable `PermitRootLogin` on all Linux machines |
| No brute force protection | Deploy fail2ban or Azure DDoS protection |
| No file integrity monitoring | Implement AIDE or equivalent |
| Cryptominer ran undetected | Add CPU usage anomaly detection |
| Cleanup commands ran freely | Alert on `chattr`, `bash_history` deletion |

---

## 🤖 About the AI Agent That Found This

This incident was detected by a custom-built Python SOC agent using:

| Component | Technology |
|-----------|-----------|
| AI Model | GPT-4o via OpenAI API |
| SIEM | Microsoft Azure Sentinel |
| Query Language | KQL (Kusto Query Language) |
| Authentication | Azure CLI Credential |
| Language | Python 3.14 |
| Libraries | `azure-monitor-query`, `azure-identity`, `openai` |

**Agent pipeline:**
```
Azure Sentinel (live data)
        ↓
Stage 1: Ingest — 3 KQL queries across SecurityAlert,
                  SecurityIncident, DeviceProcessEvents
        ↓
Stage 2: Deduplicate — skip already-processed alerts
        ↓
Stage 3: AI Triage — GPT-4o analyzes each alert
        ↓
Stage 4: Filter — remove false positives
        ↓
Stage 5: Correlate — AI finds attack chains
        ↓
Stage 6: Deep Dive — 6 targeted forensic KQL queries
        ↓
Stage 7: IR Report — complete incident documentation
```

**Performance:**
- Time from agent start to incident report: ~5 minutes
- Total API cost: $0.0395
- Events analyzed: 1,257
- Manual equivalent time: 2-4 hours

---

## 📁 Related Files

| File | Description |
|------|-------------|
| `phase3_sentinel_agent.py` | Main pipeline agent |
| `phase3_deepdive.py` | Targeted incident investigator |
| `live_chain_report.txt` | Full chain analysis output |
| `alert_log_live.json` | Persistent alert memory |

---

*Report generated with AI assistance — reviewed and reported by Sakho Aboubacar*  
*Cyber Range Environment — lognpacific.com*  
*Part of: Python + Agentic Cybersecurity AI learning track*
