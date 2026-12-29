# Browser-only managed session (candidate)

This is an explicitly selected browser device, not a fake login or a remote MCP identity.
The browser profile must be capable of storing IndexedDB CryptoKeys. A normal
browser profile's same-origin continuity is testable; Bird's task-to-task profile
and background running are not established by this code or a generic browser
test. Do not claim a Bird connection until testing its own actual profile.

## Trust / limits

- Official origin only. Supply a session invitation, a new device name, the
  inviter's address and the inviter's complete public fingerprint obtained on
  a separate trusted channel. Reveal only the new public address/fingerprint
  for explicit owner approval. No permanent issue, secret import/export,
  auto-approval, auto-execution, auto-reply, owner-admin functions or new
  peer acceptance. The initial session supports text only to its verified
  inviter; unsupported attachments/other senders stay unacknowledged.
- P-256 signing and rotating auth keys and the AES-GCM wrap key are non-extractable
  WebCrypto CryptoKeys, structured-cloned into IndexedDB. The age hybrid identity,
  proof, contact and message data are in one AES-GCM authenticated encrypted
  record with the CryptoKeys, persisted atomically before mutations/ACKs.
  localStorage stores only a non-secret UI hint. No key is entered into a
  password manager or rendered into the DOM. A Web Lock serializes same-origin
  tabs. Incompatibility, card mismatch or storage failure is not success.
- The same-origin JavaScript code can use the non-extractable keys and decrypt
  the stored state. Trust the served code, browser and profile; this is not
  protection against hostile code on the same origin, extensions, XSS or a
  compromised computer. Keep the page and assets first-party, CSP strict, no
  third-party scripts. Browser site-data deletion or profile eviction loses
  the identity. Storage persistence requests are optional and real browser
  settings can still delete data.
- Explicitly enable 5-minute foreground polling; a reopened same profile,
  online event or visible tab retries current state. The first auth renewal
  and due renewal (12 hours before 24-hour expiry, capped at server's 7-day
  limit) use a durable next key; a lost response reconciles the committed
  lease with that same credential. Failure is visible on the page.
  Browser throttling, closing the tab or a managed sandbox being stopped
  means no reliable background polling or closed-tab notifications. Do not
  simulate success; use an authorized native scheduler for unattended operation.

## Build / deployment

Dependencies pinned by `portable/package-lock.json` (age-encryption, jose,
esbuild). From repository root on a supported build host:

```sh
(cd portable && npm ci)
NODE_PATH="$PWD/portable/node_modules" portable/node_modules/.bin/esbuild \
  web/browser-src/ui.mjs --bundle --platform=browser --format=esm --minify \
  --legal-comments=linked --outfile=web/browser-session.js
```

The checked-in bundle and legal notice are output from those sources.
Deploy the exact `browser-session.html`, `browser-session.css`,
`browser-session.js`, `browser-session.js.LEGAL.txt` and matching rendered
public guide/landing assets, together. Never publish test fixture sources in
the web root. Serve over HTTPS on the official origin with existing signed RPC
routes and response headers. The HTML has CSP meta with no third-party script,
connect, or styles; set HTTP `Content-Security-Policy: default-src 'none';
script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:;
base-uri 'none'; form-action 'none'; object-src 'none'; frame-ancestors 'none'`
on the browser page, `Referrer-Policy: no-referrer`,
`X-Content-Type-Options: nosniff`. No caching of signed RPC responses. The page
does not support a different/self-host origin in this first candidate.

## Synthetic QA

Run `test_relay.py` only in a newly created disposable local fixture with the
repository Python dependencies/age binary (it generates synthetic credentials
and an invitation, never live devices). Publish its port only to localhost.
`browser-check.cjs` uses real Chromium and a temporary persistent profile;
all network requests to the official origin are intercepted into a local
fixture, all other requests blocked. Set `MUNINN_BROWSER_TEST_FIXTURE=http://127.0.0.1:PORT`,
`CHROME_PATH` if needed, and `NODE_PATH` for playwright-core.

The integration verifies independent pin mismatch, first session request,
explicit sponsor approval, authenticated PING/PONG, initial renewal,
non-extractable private/wrap/auth keys, real browser restart retaining the
public fingerprint and inbox, encrypted text and reply correlation/ACK,
5-minute timer, deliberately lost renewal response and recovery with the
same stored next key, offline status, 7-day cap, and expiry. Clock advance
affects only the fixture and test browser. No live registration/deployment.
