"""Read-only assessment of a normalized Active Directory snapshot."""
import argparse
import json
from datetime import date
from pathlib import Path

RANK = {"HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}
def assess(snapshot, as_of):
    findings = []
    def add(rule, severity, asset, evidence, remediation):
        findings.append(dict(id=f"{rule}:{asset}", rule=rule, severity=severity,
                             asset=asset, evidence=evidence, remediation=remediation))
    policy = snapshot["policy"]
    domain = snapshot["domain"]
    if policy["min_password_length"] < 14:
        add("AD-01", "MEDIUM", domain, f"Minimum length = {policy['min_password_length']}",
            "Review password length with the identity team; apply and test the agreed policy.")
    if policy["lockout_threshold"] == 0:
        add("AD-02", "HIGH", domain, "Lockout threshold = 0 (disabled)",
            "Design and test appropriate lockout/rate limiting and monitor authentication failures.")
    if policy["reversible_encryption"]:
        add("AD-03", "HIGH", domain, "Reversible encryption enabled", "Disable unless a documented exception exists.")
    names = set()
    for user in snapshot["users"]:
        name = user["name"]
        if name in names:
            raise ValueError(f"Duplicate user: {name}")
        names.add(name)
        if not user["enabled"]:
            continue
        if user["password_never_expires"]:
            add("AD-04", "HIGH" if user["privileged"] else "MEDIUM", name,
                "Enabled; password configured not to expire" + ("; privileged" if user["privileged"] else ""),
                "Review account type and exception; prefer managed service identities where appropriate.")
        if user["privileged"]:
            add("AD-05", "INFO", name, "Enabled member of selected privileged groups",
                "Confirm business need, separation of duties and monitoring.")
        last = user.get("last_logon")
        if last:
            age = (as_of-date.fromisoformat(last)).days
            if age < 0:
                raise ValueError(f"Future last logon for {name}")
            if age >= 90:
                add("AD-06","MEDIUM",name,f"Last recorded logon {age} days ago",
                    "Confirm ownership and disable or remove access only after approval.")
        else:
            add("AD-07","INFO",name,"No recorded last logon","Verify onboarding status and data completeness.")
    return sorted(findings, key=lambda x:(-RANK[x["severity"]],x["id"]))

def report(snapshot, as_of, out):
    out.mkdir(parents=True, exist_ok=True)
    findings=assess(snapshot,as_of)
    summary={s:sum(f["severity"]==s for f in findings) for s in RANK}
    (out/"findings.json").write_text(json.dumps({"domain":snapshot["domain"],"as_of":str(as_of),
        "summary":summary,"findings":findings},indent=2)+"\n")
    lines=["# AD posture assessment", "", "**Synthetic fixture — not a live audit.**",
           "",f"Domain: {snapshot['domain']} · As of: {as_of}","",
           f"Users: {len(snapshot['users'])} · Computers: {len(snapshot['computers'])}","",
           " | ".join(f"{k}: {v}" for k,v in summary.items()),""]
    for f in findings:
        lines += [f"## {f['id']} — {f['severity']}","",f"Evidence: {f['evidence']}","",f"Remediation: {f['remediation']}",""]
    (out/"assessment.md").write_text("\n".join(lines),encoding="utf-8")
    return findings

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("snapshot",type=Path); p.add_argument("--as-of",type=date.fromisoformat,required=True)
    p.add_argument("--out",type=Path,required=True)
    a=p.parse_args()
    print(f"{len(report(json.loads(a.snapshot.read_text()),a.as_of,a.out))} findings")
if __name__=="__main__": main()
