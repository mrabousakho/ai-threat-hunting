# ============================================================
# PHASE 3 — LIVE AZURE SENTINEL AGENT
# Mentor: Claude | Student: Sakho Aboubacar
# Goal: Replace alerts_input.json with live KQL queries
#       against your real Azure Sentinel environment.
#       1,800 students. Real machines. Real threats.
# ============================================================

import os
import json
import time
import re
from datetime import datetime, timezone, timedelta
from dotenv import load_dotenv
from azure.identity import AzureCliCredential
from azure.monitor.query import LogsQueryClient, LogsQueryStatus
from openai import OpenAI

load_dotenv()

# ============================================================
# CONFIGURATION
# ============================================================
CONFIG = {
    "workspace_id":  os.getenv("AZURE_WORKSPACE_ID"),
    "model":         "gpt-4o",
    "api_delay":     1,
    "look_back_hours": 24,    # how far back to pull alerts
    "max_alerts":    10,      # max alerts per run (cost control)
    "alert_log":     "alert_log_live.json",
    "chain_report":  "live_chain_report.txt",
    "pipeline_log":  "live_pipeline_log.json",
    "false_pos_rules": {
        "exclude_severities":  ["Low", "Informational"],
        "exclude_techniques":  ["T1078"],
        "known_fp_ids":        []
    }
}

# ============================================================
# CLIENTS
# ============================================================
print("=" * 60)
print("  SOC AGENT — PHASE 3 LIVE SENTINEL PIPELINE")
print(f"  Started: {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}")
print("=" * 60)
print()
print("[INIT] Connecting to Azure and OpenAI...")

try:
    credential   = AzureCliCredential()
    logs_client  = LogsQueryClient(credential)
    openai_client = OpenAI(api_key=os.getenv("OPENAI_API_KEY"))
    print("  ✅ Azure connection ready")
    print("  ✅ OpenAI connection ready")
except Exception as e:
    print(f"  ❌ Connection failed: {e}")
    print("  Did you run 'az login' first?")
    exit()

print()

# ============================================================
# STAGE 1: LIVE DATA INGESTION
# Three KQL queries pull different alert types.
# This mirrors a real SOC ingestion pipeline.
# ============================================================

def run_kql(query: str, hours: int = 24) -> list:
    """Run a KQL query and return rows as list of dicts."""
    try:
        response = logs_client.query_workspace(
            workspace_id=CONFIG["workspace_id"],
            query=query,
            timespan=timedelta(hours=hours)
        )
        if response.status == LogsQueryStatus.SUCCESS:
            rows = []
            for table in response.tables:
                cols = table.columns
                for row in table.rows:
                    rows.append(dict(zip(cols, row)))
            return rows
        else:
            print(f"  ⚠️  Query partial error: {response.partial_error}")
            return []
    except Exception as e:
        print(f"  ❌ KQL error: {e}")
        return []


def stage_ingest_live() -> list:
    """
    Pull live alerts from three sources:
    1. SecurityAlert table  — Sentinel built-in detections
    2. SecurityIncident     — Sentinel incidents
    3. DeviceProcessEvents  — suspicious process activity
    """
    alerts = []
    hours  = CONFIG["look_back_hours"]

    # --- Query 1: Sentinel Security Alerts ---
    print("  Querying SecurityAlert table...")
    q1 = f"""
SecurityAlert
| where TimeGenerated > ago({hours}h)
| where AlertSeverity in ("High", "Medium", "Critical")
| project
    AlertId = SystemAlertId,
    TimeGenerated,
    AlertName,
    AlertSeverity,
    Description,
    RemediationSteps,
    Entities,
    ProviderName
| order by TimeGenerated desc
| take {CONFIG['max_alerts']}
"""
    rows = run_kql(q1, hours)
    print(f"  Found {len(rows)} security alerts")

    for row in rows:
        alerts.append({
            "id":        f"SA-{str(row.get('AlertId','unknown'))[:8]}",
            "timestamp": str(row.get("TimeGenerated", "")),
            "source":    "SecurityAlert",
            "raw": (
                f"Alert: {row.get('AlertName','Unknown')}\n"
                f"Severity: {row.get('AlertSeverity','Unknown')}\n"
                f"Description: {row.get('Description','')}\n"
                f"Provider: {row.get('ProviderName','')}\n"
                f"Remediation: {str(row.get('RemediationSteps',''))[:200]}"
            )
        })

    # --- Query 2: Sentinel Incidents ---
    print("  Querying SecurityIncident table...")
    q2 = f"""
SecurityIncident
| where TimeGenerated > ago({hours}h)
| where Severity in ("High", "Medium", "Critical")
| project
    IncidentId = tostring(IncidentNumber),
    TimeGenerated,
    Title,
    Severity,
    Status,
    Description,
    Owner = tostring(Owner)
| order by TimeGenerated desc
| take {CONFIG['max_alerts']}
"""
    rows2 = run_kql(q2, hours)
    print(f"  Found {len(rows2)} incidents")

    for row in rows2:
        alerts.append({
            "id":        f"INC-{str(row.get('IncidentId','unknown'))[:8]}",
            "timestamp": str(row.get("TimeGenerated", "")),
            "source":    "SecurityIncident",
            "raw": (
                f"Incident: {row.get('Title','Unknown')}\n"
                f"Severity: {row.get('Severity','Unknown')}\n"
                f"Status: {row.get('Status','Unknown')}\n"
                f"Description: {row.get('Description','')}\n"
                f"Owner: {row.get('Owner','Unassigned')}"
            )
        })

    # --- Query 3: Suspicious Process Activity ---
    print("  Querying DeviceProcessEvents for suspicious activity...")
    q3 = f"""
DeviceProcessEvents
| where TimeGenerated > ago({hours}h)
| where ProcessCommandLine has_any (
    "powershell", "cmd.exe", "schtasks",
    "whoami", "net user", "mimikatz",
    "Invoke-", "DownloadString", "bypass")
| where InitiatingProcessFileName !in (
    "svchost.exe", "services.exe", "wininit.exe")
| project
    TimeGenerated,
    DeviceName,
    AccountName,
    FileName,
    ProcessCommandLine,
    InitiatingProcessFileName
| order by TimeGenerated desc
| take {CONFIG['max_alerts']}
"""
    rows3 = run_kql(q3, hours)
    print(f"  Found {len(rows3)} suspicious process events")

    for i, row in enumerate(rows3):
        alerts.append({
            "id":        f"PE-{i+1:04d}",
            "timestamp": str(row.get("TimeGenerated", "")),
            "source":    "DeviceProcessEvents",
            "raw": (
                f"EventType: SuspiciousProcess\n"
                f"Device: {row.get('DeviceName','Unknown')}\n"
                f"Account: {row.get('AccountName','Unknown')}\n"
                f"Process: {row.get('FileName','Unknown')}\n"
                f"Command: {row.get('ProcessCommandLine','')[:300]}\n"
                f"Parent: {row.get('InitiatingProcessFileName','Unknown')}"
            )
        })

    print(f"  Total alerts ingested: {len(alerts)}")
    return alerts


# ============================================================
# STAGE 2: DEDUPLICATION
# Skip alerts already in the live log.
# ============================================================

def load_live_log() -> list:
    if os.path.exists(CONFIG["alert_log"]):
        with open(CONFIG["alert_log"], "r") as f:
            return json.load(f)
    return []


def save_live_log(log: list) -> None:
    with open(CONFIG["alert_log"], "w") as f:
        json.dump(log, f, indent=2)


# ============================================================
# STAGE 3: AI TRIAGE (same as Phase 2)
# ============================================================

def clean_json_response(raw: str) -> str:
    raw = re.sub(r"```(?:json)?", "", raw).strip()
    start = raw.find("{")
    end   = raw.rfind("}")
    if start == -1 or end == -1:
        raise ValueError("No JSON found")
    return raw[start:end+1]


def analyze_alert(alert_id: str, alert_raw: str) -> dict:
    response = openai_client.chat.completions.create(
        model=CONFIG["model"],
        messages=[
            {
                "role": "system",
                "content": """You are a senior SOC analyst AI.
Analyze the security alert and return ONLY a JSON object.
No explanation. No markdown. Just raw JSON.

{
    "severity": "Critical" or "High" or "Medium" or "Low",
    "mitre_id": "T1059.003",
    "mitre_name": "technique name",
    "confidence": 0.95,
    "recommended_action": "one sentence",
    "escalate": true or false,
    "block_ip": true or false,
    "summary": "one sentence with specific details from the alert"
}

Rules:
- escalate = true if severity is Critical or High
- block_ip = true only if confirmed malicious external IP
- confidence is float 0 to 1
- Be specific — include device names, usernames, IPs in summary"""
            },
            {
                "role": "user",
                "content": f"Analyze:\n{alert_raw}"
            }
        ],
        temperature=0
    )

    raw    = response.choices[0].message.content
    tokens = response.usage.total_tokens

    try:
        result             = json.loads(clean_json_response(raw))
        result["parse_error"] = False
    except Exception:
        result = {
            "severity": "High", "mitre_id": "UNKNOWN",
            "mitre_name": "Parse error", "confidence": 0.0,
            "recommended_action": "Manual review required",
            "escalate": True, "block_ip": False,
            "summary": f"Parse error on {alert_id}",
            "parse_error": True
        }

    result["alert_id"] = alert_id
    result["tokens"]   = tokens
    return result


# ============================================================
# STAGE 4: FALSE POSITIVE FILTER
# ============================================================

def filter_alerts(alerts: list) -> tuple:
    signal, filtered = [], []
    rules = CONFIG["false_pos_rules"]

    for a in alerts:
        reasons = []
        if a["severity"] in rules["exclude_severities"]:
            reasons.append(f"severity {a['severity']} excluded")
        if a["mitre_id"] in rules["exclude_techniques"]:
            reasons.append(f"technique {a['mitre_id']} excluded")
        if a["alert_id"] in rules["known_fp_ids"]:
            reasons.append("known FP")

        if reasons:
            a["fp_reason"] = ", ".join(reasons)
            filtered.append(a)
        else:
            signal.append(a)

    return signal, filtered


# ============================================================
# STAGE 5: ATTACK CHAIN CORRELATION
# ============================================================

def correlate(signal: list) -> tuple:
    if not signal:
        return "No signal alerts after filtering.", 0

    lines = ["=== LIVE SENTINEL ALERTS ==="]
    for a in sorted(signal, key=lambda x: x.get("timestamp","")):
        lines += [
            f"ID: {a['alert_id']}",
            f"Time: {a.get('timestamp','')}",
            f"Source: {a.get('source','')}",
            f"Severity: {a['severity']}",
            f"MITRE: {a['mitre_id']} {a['mitre_name']}",
            f"Summary: {a['summary']}",
            ""
        ]

    context = "\n".join(lines)

    response = openai_client.chat.completions.create(
        model=CONFIG["model"],
        messages=[
            {
                "role": "system",
                "content": """You are a senior threat hunter analyzing live SOC alerts.
Identify attack chains, patterns, and campaigns.

Use these exact headers:

ATTACK CHAIN DETECTED: Yes or No
CAMPAIGN SEVERITY: Critical / High / Medium / Low
ATTACKER GOAL: one sentence
VICTIMS: list affected devices and users

TIMELINE:
[time] — [id] — [tactic] — [what happened]

MITRE TACTICS IN ORDER:
[n]. [TA####] [Name] — [technique]

EXECUTIVE SUMMARY:
[3-5 sentences for a CISO]

IMMEDIATE ACTIONS:
1. [action]
2. [action]
3. [action]"""
            },
            {
                "role": "user",
                "content": f"Analyze these live alerts:\n\n{context}"
            }
        ],
        temperature=0,
        max_tokens=1000
    )

    return response.choices[0].message.content, response.usage.total_tokens


# ============================================================
# STAGE 6: SAVE REPORT
# ============================================================

def save_report(results, signal, filtered, chain, meta):
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    lines = [
        "=" * 60,
        "  SOC AGENT — LIVE SENTINEL THREAT HUNTING REPORT",
        f"  Generated: {now}",
        f"  Run ID: {meta['run_id']}",
        f"  Look-back window: {CONFIG['look_back_hours']} hours",
        "=" * 60, "",
        "--- PIPELINE SUMMARY ---",
        f"Live alerts ingested:    {meta['ingested']}",
        f"New (not seen before):   {meta['new']}",
        f"Triaged by AI:           {meta['triaged']}",
        f"False positives removed: {meta['filtered']}",
        f"Signal alerts:           {meta['signal']}",
        f"Total tokens used:       {meta['tokens']}",
        f"Estimated cost:          ${meta['tokens'] * 0.000005:.4f}",
        "",
    ]

    if filtered:
        lines.append("--- FILTERED (False Positives) ---")
        for a in filtered:
            lines.append(f"  {a['alert_id']} — {a['severity']} — {a.get('fp_reason','')}")
        lines.append("")

    lines += ["--- ATTACK CHAIN ANALYSIS ---", chain, ""]
    lines.append("--- INDIVIDUAL ALERT TRIAGE ---")

    sev_order = {"Critical":0,"High":1,"Medium":2,"Low":3}
    for a in sorted(results, key=lambda x: sev_order.get(x["severity"],99)):
        lines.append(f"[{a['alert_id']}] {a['severity']} — {a['mitre_id']}")
        lines.append(f"  Source:  {a.get('source','Unknown')}")
        lines.append(f"  Summary: {a['summary']}")
        lines.append(f"  Action:  {a['recommended_action']}")
        lines.append("")

    lines += ["=" * 60, "End of report.", "=" * 60]

    with open(CONFIG["chain_report"], "w") as f:
        f.write("\n".join(lines))
    print(f"  Report saved to {CONFIG['chain_report']}")


# ============================================================
# MAIN PIPELINE
# ============================================================

def run():
    run_id    = datetime.now(timezone.utc).strftime("LIVE-%Y%m%d-%H%M%S")
    run_start = datetime.now(timezone.utc)
    total_tokens = 0

    # STAGE 1: INGEST LIVE DATA
    print("[ STAGE 1 ] Live Data Ingestion from Azure Sentinel")
    all_alerts = stage_ingest_live()
    print()

    # STAGE 2: DEDUPLICATE
    print("[ STAGE 2 ] Deduplication")
    existing_log  = load_live_log()
    already_seen  = {e["alert_id"] for e in existing_log}
    new_alerts    = [a for a in all_alerts if a["id"] not in already_seen]
    print(f"  Total ingested:      {len(all_alerts)}")
    print(f"  Already processed:   {len(already_seen)}")
    print(f"  New to analyze:      {len(new_alerts)}")
    print()

    if not new_alerts:
        print("  No new alerts. Pipeline complete.")
        return

    # STAGE 3: AI TRIAGE
    print("[ STAGE 3 ] AI Triage")
    results = []
    for alert in new_alerts:
        print(f"  Analyzing {alert['id']}...", end=" ", flush=True)
        result = analyze_alert(alert["id"], alert["raw"])
        result["timestamp"] = alert.get("timestamp","")
        result["source"]    = alert.get("source","")
        result["raw"]       = alert.get("raw","")
        result["analyzed_at"] = datetime.now(timezone.utc).isoformat()

        ind = {"Critical":"🔴","High":"🟠","Medium":"🟡","Low":"🟢"}
        print(f"{ind.get(result['severity'],'⚪')} {result['severity']}")
        results.append(result)
        total_tokens += result["tokens"]
        time.sleep(CONFIG["api_delay"])

    # Save to log
    updated_log = existing_log + results
    save_live_log(updated_log)
    print(f"  Log updated — {len(updated_log)} total alerts")
    print()

    # STAGE 4: FILTER
    print("[ STAGE 4 ] False Positive Filtering")
    signal, filtered = filter_alerts(results)
    for f in filtered:
        print(f"  FILTERED {f['alert_id']} — {f.get('fp_reason','')}")
    print(f"  Signal: {len(signal)} | Filtered: {len(filtered)}")
    print()

    # STAGE 5: CORRELATE
    print("[ STAGE 5 ] Attack Chain Correlation")
    chain, chain_tokens = correlate(signal)
    total_tokens += chain_tokens
    print(f"  Complete — {chain_tokens} tokens")
    print()

    # STAGE 6: REPORT
    print("[ STAGE 6 ] Generating Report")
    meta = {
        "run_id":   run_id,
        "ingested": len(all_alerts),
        "new":      len(new_alerts),
        "triaged":  len(results),
        "filtered": len(filtered),
        "signal":   len(signal),
        "tokens":   total_tokens
    }
    save_report(results, signal, filtered, chain, meta)
    print()

    # FINAL
    print("=" * 60)
    print("  LIVE PIPELINE COMPLETE")
    print("=" * 60)
    print(f"  Alerts from live Sentinel: {len(all_alerts)}")
    print(f"  New alerts analyzed:       {len(results)}")
    print(f"  Signal alerts:             {len(signal)}")
    print(f"  Total cost:                ${total_tokens * 0.000005:.4f}")
    print()
    print("  Chain Analysis Preview:")
    print("  " + "-" * 40)
    for line in chain.split("\n")[:6]:
        print(f"  {line}")
    print("  ...")
    print("=" * 60)


if __name__ == "__main__":
    run()

# ============================================================
# WHAT YOU JUST BUILT:
# A live threat hunting agent that:
# - Queries 3 real Sentinel tables (SecurityAlert,
#   SecurityIncident, DeviceProcessEvents)
# - Deduplicates against its own memory
# - Triages each alert with GPT-4o
# - Filters false positives
# - Correlates attack chains
# - Generates CISO-ready reports
#
# This runs against your real 1,800-student environment.
# Every alert it finds is a real event on a real machine.
#
# NEXT PHASE:
# Schedule this to run every 15 minutes automatically.
# Add email/Teams notifications for Critical findings.
# That is a production SOC agent.
# ============================================================