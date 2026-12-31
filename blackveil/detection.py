"""Deterministic detection-as-code and incident correlation.

All thresholds are illustrative. Rules create explainable findings from normalized
telemetry, never run commands or interact with external systems.
"""
from collections import defaultdict
from datetime import datetime, timedelta
from .models import digest

RULES = [
    {"id":"BV-1001","name":"Authentication failure burst","severity":"medium","weight":18,"technique":"T1110 · Brute Force","condition":"≥ 5 failures by one actor in 5 minutes","description":"Repeated failed sign-ins may indicate credential guessing."},
    {"id":"BV-1002","name":"Success after failure burst","severity":"high","weight":27,"technique":"T1078 · Valid Accounts","condition":"Successful sign-in within 10 minutes of a failure burst","description":"The actor authenticated shortly after repeated failures."},
    {"id":"BV-1003","name":"Privileged role granted","severity":"high","weight":25,"technique":"T1098 · Account Manipulation","condition":"Any explicit privileged grant","description":"A role change increased an account’s available access."},
    {"id":"BV-1004","name":"Sensitive data access surge","severity":"medium","weight":22,"technique":"T1213 · Data from Information Repositories","condition":"≥ 4 sensitive reads in 10 minutes","description":"An actor accessed multiple classified records in a short window."},
    {"id":"BV-1005","name":"Large outbound transfer","severity":"high","weight":30,"technique":"T1041 · Exfiltration Over C2 Channel (hypothesis)","condition":"Outbound event ≥ 50 MiB","description":"A large observed transfer warrants investigation; the destination and authorization need verification."},
]
RULE_BY_ID = {r["id"]:r for r in RULES}

def dt(event):
    return datetime.fromisoformat(event["timestamp"].replace("Z", "+00:00"))

def detect(events):
    grouped = defaultdict(list)
    for event in sorted(events, key=lambda e:(e["timestamp"], e["id"])):
        grouped[event["actor"]].append(event)
    signals = []
    for actor, records in sorted(grouped.items()):
        failures, reads, burst = [], [], None
        fired_reads = False
        for e in records:
            t = dt(e)
            failures = [x for x in failures if (t-dt(x)) <= timedelta(minutes=5)]
            reads = [x for x in reads if (t-dt(x)) <= timedelta(minutes=10)]
            if len(reads) < 4:
                fired_reads = False
            def emit(rule_id, evs, summary):
                rule = RULE_BY_ID[rule_id]
                key = digest([rule_id, [x["id"] for x in evs]])[:14]
                signals.append({"id":"sig-"+key,"rule_id":rule_id,"title":rule["name"],"severity":rule["severity"],"weight":rule["weight"],"technique":rule["technique"],"timestamp":e["timestamp"],"actor":actor,"host":e["host"],"evidence_ids":[x["id"] for x in evs],"summary":summary})
            if e["kind"] == "auth.failure":
                failures.append(e)
                if len(failures) == 5:
                    burst = failures.copy()
                    emit("BV-1001",burst,f"{len(burst)} failed sign-ins in a 5-minute window.")
            elif e["kind"] == "auth.success" and burst and t-dt(burst[-1]) <= timedelta(minutes=10):
                emit("BV-1002",burst+[e],"Sign-in succeeded after the observed failure burst.")
                burst = None
            elif e["kind"] == "identity.privilege_grant":
                emit("BV-1003",[e],f"Privilege grant recorded for {e['resource']}.")
            elif e["kind"] == "data.read" and e["metadata"].get("classification") == "sensitive":
                reads.append(e)
                if len(reads) >= 4 and not fired_reads:
                    emit("BV-1004",reads.copy(),f"{len(reads)} sensitive data access events within 10 minutes.")
                    fired_reads = True
            elif e["kind"] == "network.egress" and e["bytes_out"] >= 50*1024*1024:
                emit("BV-1005",[e],f"Observed {e['bytes_out']/1024/1024:.1f} MiB transferred to {e['resource']}.")
    return sorted(signals, key=lambda s:(s["timestamp"],s["id"]))

def correlate(signals, events):
    """Group an actor's findings into sessions separated by >30 minutes.

    Distinct rule weights contribute once per incident. Scores are triage
    heuristics, not probabilities. Preserve individual evidence links.
    """
    by_actor = defaultdict(list)
    for s in signals:
        by_actor[s["actor"]].append(s)
    ev_by_id = {e["id"]:e for e in events}
    incidents = []
    for actor, records in sorted(by_actor.items()):
        clusters = []
        for signal in sorted(records, key=lambda x:(x["timestamp"],x["id"])):
            if not clusters or dt(signal)-dt(clusters[-1][-1]) > timedelta(minutes=30):
                clusters.append([])
            clusters[-1].append(signal)
        for cluster in clusters:
            ids = list(dict.fromkeys(eid for s in cluster for eid in s["evidence_ids"]))
            evidence = sorted([ev_by_id[eid] for eid in ids], key=lambda e:(e["timestamp"],e["id"]))
            rule_ids = list(dict.fromkeys(s["rule_id"] for s in cluster))
            score = min(100,sum(RULE_BY_ID[r]["weight"] for r in rule_ids))
            severity = "critical" if score >= 85 else "high" if score >= 50 else "medium" if score >= 18 else "low"
            patterns = set(rule_ids)
            title = ("Suspected account compromise & data exposure" if {"BV-1002","BV-1005"} <= patterns
                     else "Suspicious authentication sequence" if "BV-1002" in patterns
                     else "Unusual outbound transfer" if "BV-1005" in patterns
                     else "Privileged access anomaly" if "BV-1003" in patterns
                     else "Sensitive data access anomaly" if "BV-1004" in patterns
                     else "Authentication anomaly")
            incidents.append({"id":"INC-"+digest([actor,cluster[0]["id"]])[:8].upper(),"title":title,
                "actor":actor,"first_seen":evidence[0]["timestamp"],"last_seen":evidence[-1]["timestamp"],
                "severity":severity,"score":score,"status":"open","signals":cluster,"evidence":evidence,
                "hosts":sorted({e["host"] for e in evidence}),"techniques":list(dict.fromkeys(s["technique"] for s in cluster)),
                "recommendations":["Verify identity and access changes with the account owner.","Validate source context and authorization before containment.","Preserve relevant telemetry and document analyst conclusions."]})
    return sorted(incidents,key=lambda i:(-i["score"],i["last_seen"],i["id"]))
