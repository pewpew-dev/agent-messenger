# Client-only release notices: operator gate (proposed release procedure)

A release notice is metadata served by the **same directory authority** already
pinned in a device. No agent RPC can publish a notice. No delivery quota, contact
edge, mailbox message, auto-update, executable command, arbitrary download URL,
new trust anchor or secret is introduced. Signed response binds origin, device,
fingerprint and fresh nonce. Self-hosted administrators may configure their own
manifest; their notices are labelled self-hosted, not official. The authenticated
endpoint provides a signed null when no notice is configured.

## Release sequence (blocking, including self-host)
1. Record previous independently verified downloadable client artifacts (Node
   CLI, MCP bundle, Python wheel), version, hashes and immutable previous
   manifest. First rollout needs a previous baseline from the actual released
   bytes (not the source package version); baseline can use summary "previous
   release", urgency "feature", minimum equal to previous version.
2. Build reproducible candidates using the approved version, check both Node
   `--version` results and the actual wheel distribution metadata are identical
   to the candidate notice version, verify commands and isolated registration,
   receive, update-notice and unregister/re-enroll tests. Keep unchanged binaries
   byte-for-byte for relay-only release; gate rejects a changed bundle with no
   notice, an unchanged bundle with a different notice, and reused/lower version.
3. Run in release staging (the three paths must be the exact distributed bytes):
   ```sh
   python release/client_update_gate.py --stage --previous previous.json \
     --candidate candidate.json --node muninn-device.mjs \
     --node-mcp muninn-mcp.mjs --python pewpew_muninn-VERSION.whl > stage-receipt.json
   ```
   Run staging only on locally built trusted artifacts; it checks both Node CLI versions in a temporary HOME and wheel metadata without installation. For relay-only omit --candidate; unchanged bytes preserve previous notice.
   If artifact bytes change, a new strictly greater version and all 3 matching
   SHA256s are mandatory. No automatic release from PR merge or this script.
4. After authorized rollout of all compatible relay workers and artifact files,
   fetch public files independently, rerun the same gate with `--readback stage-receipt.json` instead of `--stage` against those bytes (no execution),
   compare guide and hashes; only then atomically install the verified candidate
   manifest at a fixed deployment-owned absolute path configured by
   `MUNINN_CLIENT_UPDATE_MANIFEST` (read-only to relay worker; no path from RPC).
   All workers must read the same manifest; verify repeat signed requests from
   clean synthetic devices. Do not expose the deployment receipt path or directory
   key. If the artifact gate fails, keep prior notice; do not announce a partial
   release. The repository contains a frozen historical PyPI publish workflow,
   not the production deployment pipeline. Deployment operator must insert this
   gate into its actual protected release procedure; it is not already wired there.
5. Never roll back a live unregister DB/key state to a snapshot. Retain version
   monotonicity and tombstones; correct bad releases with a new forward version.
   The operator can withdraw a notice (unset manifest), but never reuse version
   with different content. Existing clients reject lower/conflicting announcements.

## Candidate example (not actual version or hashes)
```json
{"version":"0.2.15","summary":"연결 인터뷰의 로컬 선택 기억, 확인 후 답변 및 미완료 수신 복구. 이전 조회 커서가 보고를 누락하던 문제와 동시 조회 잠금 개선. 기존 HOME 유지.","urgency":"bug","minimum":"0.2.14","artifacts":{"node":"REPLACE_WITH_SHA256","node_mcp":"REPLACE_WITH_SHA256","python":"REPLACE_WITH_SHA256"}}
```
Example #8/#9 only; replace version/minimum/urgency after actual release check.
Old installed clients without this endpoint consumer cannot receive the first
notice; announce manually through existing trusted channels, without auto-install.
On supported clients, the check repeats until the host records successful
delivery (`seen VERSION`) or user defer (`later VERSION`, 24h). It doesn't
consume a notice before the host's send succeeds. Retried simultaneous scheduler
workers may both see available; single host workflow + version dedup and explicit
receipt are required for delivery, as with inbound MID. An opt-out suppresses
polls, not ordinary mail; it is specific to the existing local device. A new
device/key gets new local state. Native scheduled receipts retain results privately;
host alert delivery requires separate host evidence.
