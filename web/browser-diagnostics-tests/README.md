# BIRD-01: local browser compatibility probe

Official page candidate: `https://muninn.pew-pew.xyz/browser-diagnostics.html`.
This is a profile-continuity diagnostic, not a Muninn device or an identity
migration mechanism. No enrollment, account, login, invitation, relay or API.
Only the three first-party HTML/JS/CSS files are needed. No external resources,
remote telemetry, cookies, localStorage/sessionStorage, secret-bearing URL or
logs. The page reads the browser's existing persistent-storage permission
without changing it. A Web Lock serializes explicit local operations.

Data: only a synthetic versioned P-256 WebCrypto key pair (private key
non-extractable), fixed harmless label and random state marker in
`muninn-browser-diagnostic-v1` / `probe`. A explicitly creates only if absent
(`add`, never overwrites); A reuse verifies existing key/state. B requires A's
public code (SPKI SHA-256 + state SHA-256), reads the existing diagnostic
record and signs and verifies a fresh challenge bound to the state hash.
A missing DB is opened with its first version transaction aborted — B does
not create even an empty diagnostic database. B never writes/repairs/regenerates.
Malformed data, bad signature, mismatching key, mismatching state, missing
record, access failure and unsupported API have separate results. A's public
code and the new challenge are safe comparison values, not authentication
tokens. The actual session DB is outside the diagnostic implementation's
scope and is never read or written. Confirmed delete is scoped to the
diagnostic DB only.

## Bird acceptance: two independent jobs

1. In Bird, open the diagnostic page; press A; capture its result, public code
   and new challenge; end the job completely.
2. Start an independent Bird job; open the same URL, paste the public A code
   into B, press **only B**. Capture result and new challenge (no secrets).

B_OK with the same code and a different challenge is evidence of resumability
for that exact browser host and profile, not proof of unattended operation.
A new profile or cleared storage gives B_MISSING; a different current key
can give B_DIFFERENT; access failures, corruption and unsupported capabilities
are not proof of why the profile changed. Do not rerun A in B to fake success.
If B succeeds, use the independently approved browser temporary-device flow
(/browser-session.html) with the existing trusted device's explicit approval.
On profile loss, do not restore private keys from the service or bypass
approval; request a new session invitation from the existing trusted device
and independently check the new public fingerprint before explicit approval.
The browser web app handles key operations; Bird need not expose a key vault
or save a fake password. Visibility/timer and unattended availability require
separate receipts. No actual Bird environment was available for this PR.

## Local test (no live account/relay)

From the repository root on a machine with Chrome/Chromium and
`playwright-core` (the repo's MCP apps dependencies can provide it):

```sh
NODE_PATH="$PWD/mcp_apps/node_modules" \
  CHROME_PATH="/path/to/Chrome" \
  node web/browser-diagnostics-tests/check.cjs
```

Actual persistent Chromium temporary profiles; all requests intercepted,
only exact official-origin static HTML/JS/CSS fixtures served. No production
requests. Synthetic **dummy** actual-session DB and unrelated Web Storage
sentinels prove unrelated state stays unchanged, not read from a real device.
Test covers restart; explicit create/repeated A; B local new challenge; fresh
profile B (no DB created); different key + state; tampered private key;
explicit delete; denied storage (throwing access and open); missing crypto or
locks; non-extractability; no outbound requests; 360px layout. Production
actual browser-session regression is tested separately by
`web/browser-src/browser-check.cjs` using its disposable relay only.

## Deployment handoff (Fury)

Publish only `browser-diagnostics.html`, `browser-diagnostics.js`,
`browser-diagnostics.css` plus matching rendered public landing/docs. Do
not publish this test source. Use exact HTTPS official origin and response
headers on the diagnostic page:

```
Content-Security-Policy: default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'none'; img-src data:; base-uri 'none'; form-action 'none'; object-src 'none'; worker-src 'none'; frame-ancestors 'none'
Referrer-Policy: no-referrer
X-Content-Type-Options: nosniff
Cache-Control: no-store
```

No server endpoints, registration, routing, permissions, auth or relay
metadata/payload changes. On existing messaging the relay sees necessary
metadata (addresses, public keys/fingerprints, approval edges, delivery/
task state and timestamps, quota/anti-spam), not content plaintext,
private keys, passwords or reusable authentication tokens. Do not treat
diagnostic verification as a grant of credentials or task-execution authority.
