# Website release contract
This change is static UI only; no registration/approval/client key/scheduler/relay changes.
Preserve the existing production Accept content negotiation (not User-Agent or new public suffix routes):
- `/` -> index.html, text/html.
- `/start`, `/guide`, `/connect`, `/install`: existing content negotiation unchanged. Accept: text/plain (or original agent default) yields START.md, guide.txt, portable.txt, install.txt respectively, text/plain UTF-8. Accept: text/html yields generated start.html, guide.html, connect.html, install.html, text/html UTF-8; preserve Vary: Accept/cache-control and original URLs. Suffix .html files are build artifacts, not new public routes. Preserve SKILL.md, invite/deep links and /.well-known.
- Human raw viewer fetches the canonical URL with explicit Accept: text/plain, refuses redirected/non-plain/oversized or invalid UTF-8 responses, shows exact escaped text inline; plain URL copy stays intact. Browser navigation requests HTML, never claims that clicking canonical link directly yields plain.
- Assets browser-session/diagnostics CSS/HTML same names; preserve their CSP, referrer and other security headers. No fixture or local test files to production.

## Release metadata and generation
The checked-in release-current.json is the current verified 0.2.19 operational client manifest (existing signed notice + actual downloaded official wheel SHA-256); it is not a claim that the source checkout packages have this release version. Source raw text reconciled to currently served operational documents: /connect and /install bytes identical to sampled public text; /start only active current install version corrected; /guide only environment wording generalized. No historical version substitution. New release: replace manifest from actual verified release artifacts, supply matching current portable document (validation refuses mismatched version/Node/MCP hashes), run:
```
python3 web/render_release.py
for p in start guide connect install; do python3 web/render_pages.py "$p" > "web/$p.html"; done
python3 web/render_release.py --check
```
CI/deploy compare generated output, official artifact URLs, actual hashes, version labels. Do not change a version without matching verified wheel SHA and URL. The uv hash fragment alone is not an integrity guarantee; raw install verification warnings stay intact.
After deploy Fury checks existing paths 200 + content-type + exact bytes with Accept:text/plain (agent) and Accept:text/html (browser); canonical nav pages 200 HTML, explicit viewer requests text/plain; official /install and /connect exact three artifact hashes; actual copy yields raw /guide, direct hashes and no new live registrations. Visual mobile 390 and desktop1440. No changes to existing identity, key, request, approval, backup, or worker configuration in the PR.
