# Enterprise Active Directory Security Lab

[![Lab validation](https://github.com/marvillanuevaherrero/01-enterprise-ad-security-lab/actions/workflows/ci.yml/badge.svg)](https://github.com/marvillanuevaherrero/01-enterprise-ad-security-lab/actions/workflows/ci.yml)

A read-only Active Directory posture assessment pipeline: collect a domain snapshot, validate identity controls, prioritize findings, and produce a remediation-oriented report.

**Author:** Mar Villanueva Herrero · Cybersecurity engineering portfolio

## Scope and evidence

This is an independent, reproducible training project. All supplied organizations, accounts, hostnames, application records and telemetry are fictional. Use the tools only on your own systems or with written authorization. Sample outputs are generated from the included fixtures; they are not claims of a client engagement, production penetration test, or certification.

## Architecture — Snapshot → controls → remediation

```mermaid
flowchart LR
  A[Authorized AD read-only collector] --> B[Normalized snapshot]
  F[Synthetic fixture] --> B
  B --> C[Rule evaluation]
  C --> D[Findings JSON]
  C --> E[Remediation report]
```

## Quick start

Requirements: Python 3.10+ (standard library only).

From the repository root:

```bash
python -m src.ad_audit fixtures/domain_snapshot.json --as-of 2026-12-17 --out reports/example
python -m unittest discover -s tests -v
```

Run the automated checks:

```bash
python -m unittest discover -s tests -v
```

## Repository structure

- `collector/` — optional read-only PowerShell collector for Windows AD.
- `fixtures/` — synthetic domain inventory.
- `src/` — deterministic assessment engine and report writer.
- `docs/` — network design, rule catalog and lab validation.
- `reports/example/` — regenerated JSON and Markdown findings.

## Technical notes

The engine separates inventory evidence from findings, uses an explicit as-of date, and emits stable finding IDs for tracking. Checks cover password policy, stale enabled identities, non-expiring passwords, and privileged group exposure.

## Example outcome

7 findings in the supplied synthetic snapshot, including policy and account lifecycle review signals.

See [generated evidence](reports/example/) for the full results.

## Boundaries and limitations

No live domain is provided or contacted. The PowerShell collector requires RSAT and an authorized domain account and has not been run against AD here. Findings are posture indicators, not exploitability claims. Nested group membership is flattened by the collector for the selected privileged group IDs; trusts, GPO inheritance and delegated ACLs need additional manual review.

## Reproducibility

The tracked sample artifacts can be regenerated using the commands above. Keep any real evidence out of public Git history. Do not publish identifying logs, credentials or customer information. The tests verify the implemented behavior, not an external environment.


## License

MIT. See [LICENSE](LICENSE).
