# ============================================================
# PHASE 3 — DEEP DIVE INCIDENT INVESTIGATOR
# Mentor: Claude | Student: Sakho Aboubacar
# Target: dugglescript-linux / INC-367047
# Malware: XorDDoS / .diicot cryptominer
# Goal: Reconstruct full attack timeline using 6 KQL queries
#       then generate a complete IR report with AI analysis
# ============================================================

import os
import json
from datetime import datetime, timezone, timedelta
from dotenv import load_dotenv
from azure.identity import AzureCliCredential
from azure.monitor.query import LogsQueryClient, LogsQueryStatus
from openai import OpenAI

load_dotenv()

# ============================================================
# CONFIGURATION
# ============================================================
TARGET_MACHINE  = "dugglescript-linux"
INCIDENT_ID     = "INC-367047"
LOOK_BACK_HOURS = 72        # look back 3 days
IR_REPORT_FILE  = "IR_dugglescript_linux.txt"

CONFIG = {
    "workspace_id": os.getenv("AZURE_WORKSPACE_ID"),
    "model":        "gpt-4o",
}

# ============================================================
# INIT
# ============================================================
print("=" * 60)
print("  SOC AGENT — DEEP DIVE INCIDENT INVESTIGATOR")
print(f"  Target:   {TARGET_MACHINE}")
print(f"  Incident: {INCIDENT_ID}")
print(f"  Look-back: {LOOK_BACK_HOURS} hours")
print(f"  Started:  {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}")
print("=" * 60)
print()

try:
    credential    = AzureCliCredential()
    logs_client   = LogsQueryClient(credential)
    openai_client = OpenAI(api_key=os.getenv("OPENAI_API_KEY"))
    print("  ✅ Azure connected")
    print("  ✅ OpenAI connected")
except Exception as e:
    print(f"  ❌ Connection failed: {e}")
    exit()

print()

# ============================================================
# KQL RUNNER
# ============================================================

def run_kql(label: str, query: str, hours: int = None) -> list:
    """Run a KQL query and return results as list of dicts."""
    h = hours or LOOK_BACK_HOURS
    print(f"  Running: {label}...", end=" ", flush=True)
    try:
        response = logs_client.query_workspace(
            workspace_id=CONFIG["workspace_id"],
            query=query,
            timespan=timedelta(hours=h)
        )
        if response.status == LogsQueryStatus.SUCCESS:
            rows = []
            for table in response.tables:
                cols = table.columns
                for row in table.rows:
                    rows.append(dict(zip(cols, row)))
            print(f"{len(rows)} results")
            return rows
        else:
            print(f"partial error: {response.partial_error}")
            return []
    except Exception as e:
        print(f"ERROR: {e}")
        return []


# ============================================================
# 6 INVESTIGATIVE KQL QUERIES
# Each one answers a specific forensic question.
# ============================================================

findings = {}

# --- QUERY 1: Process Timeline ---
# What processes ran on this machine? In what order?
# This reconstructs the attacker's actions step by step.
print("[ QUERY 1 ] Process execution timeline")
q1 = f"""
DeviceProcessEvents
| where TimeGenerated > ago({LOOK_BACK_HOURS}h)
| where DeviceName has "{TARGET_MACHINE}"
| project
    TimeGenerated,
    AccountName,
    FileName,
    ProcessCommandLine,
    InitiatingProcessFileName,
    InitiatingProcessCommandLine
| order by TimeGenerated asc
| take 50
"""
findings["process_timeline"] = run_kql("Process timeline", q1)

# --- QUERY 2: Network Connections ---
# What IPs did this machine talk to?
# C2 servers, crypto mining pools, exfiltration endpoints.
print()
print("[ QUERY 2 ] Network connections")
q2 = f"""
DeviceNetworkEvents
| where TimeGenerated > ago({LOOK_BACK_HOURS}h)
| where DeviceName has "{TARGET_MACHINE}"
| where RemoteIPType == "Public"
| summarize
    ConnectionCount = count(),
    Ports = make_set(RemotePort),
    FirstSeen = min(TimeGenerated),
    LastSeen = max(TimeGenerated)
  by RemoteIP, RemoteUrl, InitiatingProcessFileName
| order by ConnectionCount desc
| take 20
"""
findings["network_connections"] = run_kql("Network connections", q2)

# --- QUERY 3: File Activity ---
# What files were created, deleted, or modified?
# Malware drops, cleanup operations, persistence files.
print()
print("[ QUERY 3 ] File activity")
q3 = f"""
DeviceFileEvents
| where TimeGenerated > ago({LOOK_BACK_HOURS}h)
| where DeviceName has "{TARGET_MACHINE}"
| project
    TimeGenerated,
    ActionType,
    FileName,
    FolderPath,
    InitiatingProcessFileName,
    InitiatingProcessAccountName
| order by TimeGenerated asc
| take 50
"""
findings["file_activity"] = run_kql("File activity", q3)

# --- QUERY 4: Logon Events ---
# Who logged in? From where? When?
# Identifies the initial access vector.
print()
print("[ QUERY 4 ] Logon events")
q4 = f"""
DeviceLogonEvents
| where TimeGenerated > ago({LOOK_BACK_HOURS}h)
| where DeviceName has "{TARGET_MACHINE}"
| project
    TimeGenerated,
    ActionType,
    AccountName,
    LogonType,
    RemoteIP,
    RemoteDeviceName
| order by TimeGenerated asc
| take 30
"""
findings["logon_events"] = run_kql("Logon events", q4)

# --- QUERY 5: Persistence Mechanisms ---
# Scheduled tasks, cron jobs, services, startup items.
# The attacker wants to survive reboots.
print()
print("[ QUERY 5 ] Persistence mechanisms")
q5 = f"""
DeviceProcessEvents
| where TimeGenerated > ago({LOOK_BACK_HOURS}h)
| where DeviceName has "{TARGET_MACHINE}"
| where ProcessCommandLine has_any (
    "crontab", "systemctl", "chkconfig",
    "rc.local", "init.d", "authorized_keys",
    "bashrc", "bash_profile", "profile",
    ".diicot", "xmrig", "stratum")
| project
    TimeGenerated,
    AccountName,
    FileName,
    ProcessCommandLine,
    InitiatingProcessFileName
| order by TimeGenerated asc
"""
findings["persistence"] = run_kql("Persistence mechanisms", q5)

# --- QUERY 6: Defense Evasion ---
# Log clearing, history deletion, attribute changes.
# The attacker covering their tracks.
print()
print("[ QUERY 6 ] Defense evasion")
q6 = f"""
DeviceProcessEvents
| where TimeGenerated > ago({LOOK_BACK_HOURS}h)
| where DeviceName has "{TARGET_MACHINE}"
| where ProcessCommandLine has_any (
    "bash_history", "chattr", "rm -rf",
    "unset HISTFILE", "history -c",
    "/dev/null", "shm", "rete")
| project
    TimeGenerated,
    AccountName,
    FileName,
    ProcessCommandLine,
    InitiatingProcessFileName
| order by TimeGenerated asc
"""
findings["defense_evasion"] = run_kql("Defense evasion", q6)

# ============================================================
# BUILD AI CONTEXT FROM ALL 6 QUERIES
# ============================================================

print()
print("[ AI ANALYSIS ] Building investigation context...")

def format_findings(findings: dict) -> str:
    """Format all query results into a structured context."""
    lines = []
    lines.append(f"=== INCIDENT INVESTIGATION: {TARGET_MACHINE} ===")
    lines.append(f"Incident: {INCIDENT_ID}")
    lines.append(f"Known malware: XorDDoS / .diicot cryptominer")
    lines.append(f"Known attacker action: cleanup via SSH as root")
    lines.append("")

    section_labels = {
        "process_timeline":   "PROCESS EXECUTION TIMELINE",
        "network_connections": "NETWORK CONNECTIONS",
        "file_activity":       "FILE ACTIVITY",
        "logon_events":        "LOGON EVENTS",
        "persistence":         "PERSISTENCE MECHANISMS",
        "defense_evasion":     "DEFENSE EVASION ACTIVITY"
    }

    for key, label in section_labels.items():
        rows = findings.get(key, [])
        lines.append(f"--- {label} ({len(rows)} events) ---")

        if not rows:
            lines.append("  No events found in this category.")
        else:
            for row in rows[:15]:  # limit per section
                # Format each row as readable key: value pairs
                parts = []
                for k, v in row.items():
                    if v is not None and str(v).strip():
                        val = str(v)[:150]  # truncate long values
                        parts.append(f"{k}: {val}")
                lines.append("  " + " | ".join(parts))
        lines.append("")

    return "\n".join(lines)


context = format_findings(findings)
total_events = sum(len(v) for v in findings.values())
print(f"  Total events across all queries: {total_events}")
print(f"  Context size: {len(context)} characters")

# ============================================================
# AI DEEP DIVE ANALYSIS
# ============================================================

print()
print("[ AI ANALYSIS ] Running deep dive IR analysis...")

response = openai_client.chat.completions.create(
    model=CONFIG["model"],
    messages=[
        {
            "role": "system",
            "content": """You are a senior incident responder with 
10 years of Linux forensics experience. You specialize in 
cryptominer and botnet investigations.

Analyze the forensic data and produce a complete IR report.
Use these exact headers:

INCIDENT SUMMARY
ATTACK TIMELINE (chronological, specific timestamps)
INITIAL ACCESS (how did attacker get in?)
EXECUTION (what did the malware do?)
PERSISTENCE (how did attacker plan to survive reboot?)
DEFENSE EVASION (how did attacker cover tracks?)
COMMAND AND CONTROL (what IPs/domains did it contact?)
IMPACT ASSESSMENT (what damage was done?)
INDICATORS OF COMPROMISE (IOCs — IPs, files, hashes, domains)
CONTAINMENT STEPS (immediate actions to take right now)
REMEDIATION STEPS (how to fully clean this machine)
LESSONS LEARNED (what detection gap allowed this?)

Be specific. Use exact timestamps, filenames, IPs, and 
command lines from the data. This report will be read by
a CISO and used to brief an incident response team."""
        },
        {
            "role": "user",
            "content": f"Analyze this incident forensic data:\n\n{context}"
        }
    ],
    temperature=0,
    max_tokens=2000
)

ir_analysis  = response.choices[0].message.content
total_tokens = response.usage.total_tokens

print(f"  Analysis complete — {total_tokens} tokens")

# ============================================================
# SAVE IR REPORT
# ============================================================

now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

report_lines = [
    "=" * 60,
    "  INCIDENT RESPONSE REPORT",
    f"  Target Machine: {TARGET_MACHINE}",
    f"  Incident ID:    {INCIDENT_ID}",
    f"  Generated:      {now}",
    f"  Analyst:        SOC Agent (AI-assisted)",
    "=" * 60,
    "",
    "=== RAW FINDINGS SUMMARY ===",
    f"Process events:     {len(findings['process_timeline'])}",
    f"Network connections:{len(findings['network_connections'])}",
    f"File events:        {len(findings['file_activity'])}",
    f"Logon events:       {len(findings['logon_events'])}",
    f"Persistence events: {len(findings['persistence'])}",
    f"Evasion events:     {len(findings['defense_evasion'])}",
    f"Total events:       {total_events}",
    "",
    "=== AI-GENERATED IR REPORT ===",
    "",
    ir_analysis,
    "",
    "=" * 60,
    "  END OF REPORT",
    f"  Tokens used: {total_tokens}",
    f"  Est. cost:   ${total_tokens * 0.000005:.4f}",
    "=" * 60
]

with open(IR_REPORT_FILE, "w", encoding="utf-8") as f:
    f.write("\n".join(report_lines))

print(f"  IR report saved to {IR_REPORT_FILE}")

# ============================================================
# PRINT SUMMARY TO SCREEN
# ============================================================

print()
print("=" * 60)
print("  DEEP DIVE COMPLETE")
print("=" * 60)
print()
print("  FORENSIC DATA COLLECTED:")
print(f"  Process timeline:    {len(findings['process_timeline'])} events")
print(f"  Network connections: {len(findings['network_connections'])} IPs")
print(f"  File activity:       {len(findings['file_activity'])} events")
print(f"  Logon events:        {len(findings['logon_events'])} events")
print(f"  Persistence:         {len(findings['persistence'])} events")
print(f"  Defense evasion:     {len(findings['defense_evasion'])} events")
print()
print("  IR REPORT PREVIEW:")
print("  " + "-" * 40)
for line in ir_analysis.split("\n")[:20]:
    print(f"  {line}")
print("  ...")
print()
print(f"  Full report: {IR_REPORT_FILE}")
print(f"  Cost: ${total_tokens * 0.000005:.4f}")
print("=" * 60)

# ============================================================
# WHAT YOU JUST BUILT:
# A targeted incident deep dive agent that:
# 1. Runs 6 forensic KQL queries against a specific machine
# 2. Collects process, network, file, logon, persistence,
#    and evasion evidence automatically
# 3. Feeds all evidence to GPT-4o for IR analysis
# 4. Generates a complete IR report with IOCs, timeline,
#    containment steps, and remediation guidance
#
# This is what a Tier 2/3 analyst does manually in 2-4 hours.
# Your agent does it in under 2 minutes.
#
# TO INVESTIGATE A DIFFERENT MACHINE:
# Change TARGET_MACHINE at the top of this file.
# Everything else runs automatically.
# ============================================================