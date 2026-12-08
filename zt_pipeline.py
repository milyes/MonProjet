from __future__ import annotations
from datetime import datetime, timezone
import hashlib, json, re, time
from dataclasses import dataclass, asdict
from typing import Any

GRAY_MIN, GRAY_MAX, LLM_MIN = 0.40, 0.70, 0.75
ALLOWED_FIELDS = {"event_id","tenant_id","event_type","timestamp","source_ip_hash","geo_country","risk_score","affected_resource_type","affected_resource_id_hash","mfa_status","conditional_access_policy","related_secure_score_delta","raw_data_excluded","exclusion_reason"}
ALLOWED_RES = {"mailbox","user","app","device","sharepoint"}
SECRETS = ("sk-","AKIA","ghp_","-----BEGIN PRIVATE KEY-----")
PII_RE = (re.compile(r"[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}",re.I),re.compile(r"\b\d{3}-\d{3}-\d{4}\b"),re.compile(r"\b[A-Z]{2}\d{6}[A-Z]?\b"))

@dataclass
class Finding:
    check_id: str; severity: str; status: str; title: str; evidence: dict[str, Any]; remediation: str; secure_score_impact: int = 0

def shash(v: str, salt: str) -> str:
    return f"sha256:{hashlib.sha256(f'{salt}:{v}'.encode()).hexdigest()[:16]}"

def preprocess(raw: dict[str, Any], salt: str) -> dict[str, Any]:
    ev = dict(raw); reasons: list[str] = []
    if "source_ip" in ev: ev["source_ip_hash"] = shash(str(ev.pop("source_ip")), salt)
    if "affected_resource_id" in ev: ev["affected_resource_id_hash"] = shash(str(ev.pop("affected_resource_id")), salt)
    clean: dict[str, Any] = {}
    for k, v in ev.items():
        if k not in ALLOWED_FIELDS: reasons.append(f"drop:{k}"); continue
        s = str(v)
        for p in PII_RE:
            if p.search(s): reasons.append(f"pii:{k}"); s = p.sub("[REDACTED]", s)
        clean[k] = s
    for req in ("event_id","tenant_id","event_type","timestamp","source_ip_hash","geo_country","risk_score","affected_resource_type","affected_resource_id_hash"):
        if not clean.get(req): raise ValueError(f"missing:{req}")
    if not re.fullmatch(r"evt-\d{4}-\d{2}-\d{2}-\d{5}", clean["event_id"]): raise ValueError("bad_event_id")
    if len(clean["geo_country"]) != 2: raise ValueError("bad_geo")
    if not (clean["source_ip_hash"].startswith("sha256:") and clean["affected_resource_id_hash"].startswith("sha256:")): raise ValueError("unhashed_id")
    rs = float(clean["risk_score"])
    if not (0.0 <= rs <= 1.0): raise ValueError("bad_risk")
    clean["risk_score"] = rs
    clean["related_secure_score_delta"] = int(float(clean.get("related_secure_score_delta") or 0))
    clean["raw_data_excluded"] = True
    clean["exclusion_reason"] = "; ".join(reasons) or "loi25_clean"
    return clean

def worker_m365(client: Any, tenant_id: str) -> dict[str, Any]:
    t0 = time.time(); findings: list[Finding] = []; missing: list[str] = []
    for fn, cid, sev_f, sev_p, title, rem, imp in (
        ("get_mfa_report","M365-MFA-001","high","low","Couverture MFA","Forcer MFA via CA",-15),
        ("get_conditional_access_policies","M365-CA-002","critical","low","Blocage auth legacy","Bloquer auth legacy CA",-20),
        ("get_secure_score","M365-SS-003","medium","medium","Secure Score","Prioriser actions >10 pts",0),
    ):
        try:
            data = getattr(client, fn)(tenant_id)
            if cid == "M365-MFA-001":
                ok = float(data["coverage"]) >= 0.95
                findings.append(Finding(cid, sev_f if not ok else sev_p, "pass" if ok else "fail", f"{title} {float(data['coverage'])*100:.1f}%", {"coverage": data["coverage"]}, rem, imp if float(data["coverage"]) < 0.9 else 0))
            elif cid == "M365-CA-002":
                ok = any("block-legacy" in str(p.get("name","")).lower() for p in data)
                findings.append(Finding(cid, sev_f if not ok else sev_p, "pass" if ok else "fail", title, {"policies": len(data), "block_legacy": ok}, rem, imp if not ok else 0))
            else:
                findings.append(Finding(cid, sev_p, "pass", f"{title} {data['current']}/100", dict(data), rem, int(data.get("delta",0))))
        except Exception as e:
            missing.append(f"{cid}:{e}")
    return {"worker":"m365_config","tenant_id":tenant_id,"elapsed_ms":int((time.time()-t0)*1000),"findings":[asdict(f) for f in findings],"missing_sources":missing,"partial":bool(missing)}

def watchdog(ev: dict[str, Any], worker_out: dict[str, Any], llm_conf: float | None = None) -> dict[str, Any]:
    blob = json.dumps({"ev": ev, "w": worker_out}, default=str); fails: list[str] = []
    for s in SECRETS:
        if s in blob: fails.append(f"secret:{s[:4]}")
    if ev.get("affected_resource_type") not in ALLOWED_RES: fails.append("bad_resource_type")
    if ev.get("raw_data_excluded") is not True: fails.append("raw_not_excluded")
    rs = float(ev.get("risk_score", -1.0))
    if not (0.0 <= rs <= 1.0): fails.append("risk_out_of_bounds")
    if fails: path, reason = "blocked_by_rules", ",".join(fails)
    elif rs < GRAY_MIN or rs > GRAY_MAX: path, reason = "approved_direct", f"risk={rs}"
    elif llm_conf is None: path, reason = "escalated_human", "gray_no_llm"
    elif llm_conf >= LLM_MIN: path, reason = "llm_evaluation_approved", f"conf={llm_conf}"
    else: path, reason = "escalated_human", f"conf_low:{llm_conf}"
    return {"path": path, "reason": reason, "risk": rs, "partial": worker_out.get("partial", False), "missing_sources": worker_out.get("missing_sources", [])}

def build_ciso_report(ev: dict[str, Any], worker_out: dict[str, Any], dec: dict[str, Any]) -> dict[str, Any]:
    suffix = ev["event_id"].split("-")[-1]
    missing = list(worker_out.get("missing_sources", []))
    is_partial = bool(worker_out.get("partial", False) or missing)
    summary = f"{ev['event_type']} ({ev['geo_country']}) / MFA {ev.get('mfa_status','n/a')}, delta {ev.get('related_secure_score_delta',0)}"
    report: dict[str, Any] = {
        "report_id": f"rpt-2026-09-10-{suffix}",
        "tenant_id": ev["tenant_id"],
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "watchdog_path": dec["path"],
        "risk_final": dec["risk"],
        "summary": summary[:240],
        "findings": worker_out.get("findings", []),
        "limits": {"missing_sources": missing},
        "trace": {"rules_version": "v3.2.1", "prompt_version": "watchdog-eval-v2.4"},
    }
    if is_partial:
        report["limites_analyse"] = f"Analyse partielle : sources manquantes -> {', '.join(missing)}"
    return report

if __name__ == "__main__":
    class FlakyGraph:
        def get_mfa_report(self, tid): raise TimeoutError("Graph MFA timeout")
        def get_conditional_access_policies(self, tid): return [{"name": "Block-Legacy-Auth"}]
        def get_secure_score(self, tid): return {"current": 62, "delta": -12}
    ev = preprocess({"event_id":"evt-2026-09-10-00417","tenant_id":"client-sante-042","event_type":"anomalous_signin","timestamp":"2026-09-10T14:22:07Z","source_ip":"185.220.101.4","geo_country":"RO","risk_score":0.87,"affected_resource_type":"mailbox","affected_resource_id":"user@hopital.ca","mfa_status":"failed","conditional_access_policy":"block-legacy-auth","related_secure_score_delta":-12,"email_leak":"jean.dupont@hopital.ca"}, "salt-demo")
    w = worker_m365(FlakyGraph(), ev["tenant_id"])
    d = watchdog(ev, w)
    print(json.dumps(build_ciso_report(ev, w, d), indent=2, ensure_ascii=False))
