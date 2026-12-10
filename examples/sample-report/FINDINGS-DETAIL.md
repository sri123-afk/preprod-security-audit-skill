# Findings Detail: example-shop

## SEC-001 Orders endpoint lacks tenant predicate

- Severity: P1
- Reachability: Authenticated
- Class: CORE-07; domains: 19
- Classification: CWE-639; OWASP A01:2025
- Location: `src/orders/get.ts:L20-L41`
- Verification: upheld; record verified: true

### Exploit scenario

A user in tenant A requests an order id from tenant B and receives it because the query filters on id alone.

### Impact

Cross-tenant disclosure of order data.

### Trace

- source: `src/orders/get.ts:L21` id from path
- sink: `src/orders/get.ts:L33` query by id only

### Evidence

- src/orders/get.ts:L33 SELECT * FROM orders WHERE id = $1

### Fix (proposed)

Add tenant predicate and row-level security


### Regression test (proposed)

Two-tenant test expects 404 for a foreign order id

### Residual risk

Sibling endpoints need the same review.

## SEC-004 Missing Permissions-Policy header

- Severity: P3 (hardening)
- Reachability: Unauthenticated remote
- Class: WEB-16; domains: 23
- Classification: CWE-693; OWASP A02:2025
- Location: `next.config.js:L5-L12`
- Verification: upheld; record verified: true

### Exploit scenario

No exploit path found; header would reduce browser feature exposure if another flaw appears.

### Impact

Hardening only.

### Trace

- source: `next.config.js:L5` headers() config
- sink: `next.config.js:L12` no Permissions-Policy emitted

### Evidence

- next.config.js:L5-L12

