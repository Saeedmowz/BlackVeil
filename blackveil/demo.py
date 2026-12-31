"""Repeatable synthetic dataset. Reserved example IPs; no live collection."""
from datetime import datetime, timedelta, timezone
from random import Random

def demo_events():
    # Fixed timestamps make screenshots, tests, and incident replay repeatable.
    base = datetime(2026,12,30,8,0,tzinfo=timezone.utc)
    rng = Random(42)
    events=[]
    def add(minute, actor, kind, host, source="192.0.2.18", resource="-", bytes_out=0, metadata=None):
        stamp = base + timedelta(minutes=minute)
        events.append({"id":f"evt-{len(events)+1:05d}","timestamp":stamp.isoformat().replace("+00:00","Z"),"actor":actor,"kind":kind,"host":host,"source":source,"resource":resource,"bytes_out":bytes_out,"metadata":metadata or {}})
    names=["ava.chen","liam.jones","noah.patel","mia.wong","leo.martin","ops.service"]
    hosts=["auth-gateway","finance-api","dev-workstation","storage-prod","edge-proxy"]
    for _ in range(420):
        minute=rng.randrange(0,360)
        add(minute,rng.choice(names),rng.choice(["auth.success","system.info","endpoint.process","data.read"]),rng.choice(hosts),f"192.0.2.{rng.randrange(10,99)}",rng.choice(["dashboard","policy","customer-index","health-check"]),metadata={"environment":"synthetic","classification":"public"})
    for j in range(7): add(205+j/2,"svc.backup","auth.failure","auth-gateway","198.51.100.73","SSO")
    add(209,"svc.backup","auth.success","auth-gateway","198.51.100.73","SSO")
    add(211,"svc.backup","identity.privilege_grant","identity-prod","198.51.100.73","FinanceAdmin")
    for j in range(5): add(214+j,"svc.backup","data.read","finance-api","198.51.100.73",f"finance-records-{j+1}",metadata={"classification":"sensitive"})
    add(228,"svc.backup","network.egress","edge-proxy","198.51.100.73","203.0.113.42",286*1024*1024)
    for j in range(6): add(273+j/2,"kai.lee","auth.failure","auth-gateway","198.51.100.101","SSO")
    add(278,"kai.lee","auth.success","auth-gateway","198.51.100.101","SSO")
    add(279,"kai.lee","identity.privilege_grant","identity-prod","198.51.100.101","CloudOperator")
    add(308,"data.pipeline","network.egress","storage-prod","192.0.2.111","203.0.113.88",84*1024*1024)
    for j in range(4): add(326+j,"intern.lab","data.read","finance-api","192.0.2.144",f"restricted-{j+1}",metadata={"classification":"sensitive"})
    return sorted(events,key=lambda e:(e["timestamp"],e["id"]))
