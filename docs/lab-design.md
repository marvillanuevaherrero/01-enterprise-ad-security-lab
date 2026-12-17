# Lab design and validation

## Isolated topology

```mermaid
flowchart LR
  A[Windows admin workstation] -->|LDAP / authorized read-only queries| B[DC01 - isolated domain]
  C[WS01 - joined test workstation] --> B
  A -->|normalized JSON, offline| D[Python assessment]
  D --> E[Remediation report]
```

Use a host-only virtual network with no bridged access. Create a test domain and test identities; do not copy production directory data. The Python path works without Windows or a domain.

## Rule catalog

| Rule | Evidence | Reason for review |
|---|---|---|
| AD-01 | configured minimum length under 14 | locally chosen baseline; not a universal mandate |
| AD-02 | lockout disabled | review resistance to repeated failures and denial-of-service trade-offs |
| AD-03 | reversible encryption | potential credential exposure |
| AD-04 | enabled non-expiring password | review exceptions and managed accounts; not a blanket rotation mandate |
| AD-05 | selected privileged membership | inventory signal, not automatically a vulnerability |
| AD-06 | last logon at least 90 days old | review stale access |
| AD-07 | missing timestamp | distinguish missing evidence from inactivity |

## Optional Windows validation

1. Configure an isolated AD lab with RSAT on an admin workstation.
2. Run `collector/Export-ADSnapshot.ps1 -OutputPath local/domain.json` using permitted read-only access.
3. Inspect the snapshot for identifiers before using it. Never commit it.
4. Run the analyzer with an explicit date.
5. Review each finding with the lab owner; make approved changes through normal administration.
6. Re-export and compare finding IDs. Mark closure only when evidence confirms it.

## Evidence references

- [Microsoft Active Directory PowerShell module](https://learn.microsoft.com/powershell/module/activedirectory/)
- [Microsoft AD security guidance](https://learn.microsoft.com/windows-server/identity/ad-ds/plan/security-best-practices/)
