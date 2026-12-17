# AD posture assessment

**Synthetic fixture — not a live audit.**

Domain: corp.example.test · As of: 2026-12-17

Users: 5 · Computers: 2

HIGH: 2 | MEDIUM: 3 | LOW: 0 | INFO: 2

## AD-02:corp.example.test — HIGH

Evidence: Lockout threshold = 0 (disabled)

Remediation: Design and test appropriate lockout/rate limiting and monitor authentication failures.

## AD-04:alice — HIGH

Evidence: Enabled; password configured not to expire; privileged

Remediation: Review account type and exception; prefer managed service identities where appropriate.

## AD-01:corp.example.test — MEDIUM

Evidence: Minimum length = 8

Remediation: Review password length with the identity team; apply and test the agreed policy.

## AD-04:svc-app — MEDIUM

Evidence: Enabled; password configured not to expire

Remediation: Review account type and exception; prefer managed service identities where appropriate.

## AD-06:bob — MEDIUM

Evidence: Last recorded logon 190 days ago

Remediation: Confirm ownership and disable or remove access only after approval.

## AD-05:alice — INFO

Evidence: Enabled member of selected privileged groups

Remediation: Confirm business need, separation of duties and monitoring.

## AD-07:new-hire — INFO

Evidence: No recorded last logon

Remediation: Verify onboarding status and data completeness.
