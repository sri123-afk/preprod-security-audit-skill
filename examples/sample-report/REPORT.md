# Security Audit Report: example-shop

Run 1, generated 2026-10-29T00:00:00Z.
Scope: Full audit of main branch.
Commit: `abc1234`.
Excluded: vendor/.

## Release recommendation: Fix before release

| P0 | P1 | P2 | P3 | Hardening | Needs validation | Rejected |
| :-- | :-- | :-- | :-- | :-- | :-- | :-- |
| 0 | 1 | 0 | 0 | 1 | 1 | 1 |

Severity: P0 release blocker, P1 fix before launch, P2 current sprint, P3 hardening. Only confirmed records carry severity.

## Coverage

Units: 2. checked: 1, blocked: 1.

Blocked units (coverage gaps):
- U-002 Mobile app: Source for the mobile app is in a separate private repository not provided

## Confirmed findings

### Authenticated

| ID | Severity | Title | Location | Class | CWE | OWASP 2025 |
| :-- | :-- | :-- | :-- | :-- | :-- | :-- |
| SEC-001 | P1 | Orders endpoint lacks tenant predicate | `src/orders/get.ts:L20-L41` | CORE-07 | CWE-639 | A01:2025 |

**SEC-001** A user in tenant A requests an order id from tenant B and receives it because the query filters on id alone.

## Hardening notes

- **SEC-004** Missing Permissions-Policy header (`next.config.js:L5-L12`)

## Needs validation

See NEEDS-VALIDATION.md. These leads carry no severity until the unresolved fact is settled.

- **SEC-002** Webhook replay window may be too wide: Whether the processed_events table has a UNIQUE constraint on event id in the production schema.

