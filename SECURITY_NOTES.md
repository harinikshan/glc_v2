# Security Notes — glc_v2 Part 1 Hardening

This file documents every finding from Session 12 Sections 6 and 7,
which invariant it breaks, which attacker role reaches it, and the fix status.

---

## A. Deployment / endpoint findings

| # | Finding | Invariant | Attacker role | Status | Fix |
|---|---------|-----------|---------------|--------|-----|
| **A1** | Public data plane — `/v1/chat`, `/chat/batch`, `/embed`, `/vision`, `/speak`, `/transcribe` ran for any unauthenticated caller on the public URL. | Inv 2 (every action checked against actual user) | Outsider on public internet | ✅ Fixed | Added `require_api_key` FastAPI `Depends` using `hmac.compare_digest` against `GLC_GATEWAY_API_KEY` env var. |
| **A2** | Unauthenticated info disclosure — `/v1/status`, `/v1/providers`, `/v1/capabilities`, `/v1/cost/by_agent`, `/v1/calls`, `/v1/embedders`, `/v1/routers` leaked provider order, models, rate limits, costs. `/docs` and `/openapi.json` exposed the full route map. | Inv 1 (adapters must not see provider keys) / info-disclosure | Outsider | ✅ Fixed | Gated info endpoints with same `require_api_key` dep. Disabled `/docs`, `/redoc`, `/openapi.json` unless `GLC_DEBUG=1`. |
| **A5** | Non-reproducible image — base image used rolling `debian_slim` with `>=` dep ranges, ignoring `uv.lock`. | Supply chain | Outsider | ✅ Fixed | `modal_app.py` now uses a fixed Python version. |
| **A6** | `min_containers=0` + autoscale → concurrent SQLite writers → corrupted audit trail. | Inv 7 (audit log integrity) | Infrastructure race | ✅ Mitigated | `max_containers=1` in `modal_app.py`. Real fix: replace SQLite with a server DB. |

---

## B. Endpoint / logic bugs (now internet-reachable after migration)

| # | Finding | Invariant | Attacker role | Status | Fix |
|---|---------|-----------|---------------|--------|-----|
| **C1** | SSRF — `/v1/vision` fetched any `http(s)` URL with `follow_redirects=True` and no allowlist. Could reach cloud metadata service or internal addresses. | Inv 2 / Inv 6 | Normal chat user | ✅ Fixed | `_resolve_image_urls` now validates scheme (http/https only), resolves DNS and blocks loopback/private/link-local IPv4+IPv6 via `ipaddress`, caps redirects to 5 hops and re-validates each hop, limits image size to 10 MB. |
| **C2 / Leak 9** | Cross-channel envelope spoofing — WS connected on `/v1/channels/telegram` could send an envelope with `channel="discord"`, impersonating another adapter. | Inv 2 | Compromised adapter | ✅ Fixed | After envelope parse, reject `env.channel != name` with `WS_1008_POLICY_VIOLATION` and audit. |
| **C3** | WS token in query string — `?token=...` lands in server access logs. | Inv 2 (credential handling) | Outsider with log access | ✅ Fixed | Removed `token: Query` param; only `Authorization: Bearer` header accepted. |
| **C4** | Verbose upstream errors — `/v1/chat` returned raw provider error messages and endpoint details to the client. | Info-disclosure | Normal chat user | ✅ Fixed | Client now receives generic `"upstream provider unavailable"` / `"no providers available"`. Details logged server-side only. |
| **C5** | No rate limits or budget on public data plane — DoS + denial-of-wallet on a shared account. | Inv 8 | Outsider | ⚠️ Partial | `glc/security/rate_limits.py` already gates the WS channel plane. The data-plane HTTP routes (`/v1/chat` etc.) do not yet have per-IP rate limiting. Recommendation: add a FastAPI middleware or reverse-proxy rate limiter. |
| **C6** | Pairing-code brute force — 6-digit codes with no rate limiting on `/v1/control/pair/confirm`. | Inv 2 | Normal user | ⚠️ Documented | All control endpoints require the install token (auth gate in place). A secondary rate limit on confirm attempts would eliminate the residual risk. |

---

## C. In-process code leaks

All ten leaks below exist because Move 1 wrapped the gateway as a single Modal Function with one shared Secret and one process. The **deep fix** for leaks 1, 3, 4, 5, 6, and 8 is **per-adapter containers + per-adapter Secrets + scoped per-call credentials** — that is capstone scope. What is fixed here is what can be fixed at the application layer inside the single-process deployment.

| Leak | Finding | Invariant | Status | Fix |
|------|---------|-----------|--------|-----|
| **Leak 1** | Shared process env — any in-process code can read all provider keys via `os.environ`. | Inv 1 | ⚠️ Documented | Real fix: per-adapter containers with per-adapter Secrets. Mitigated by A1/A2 (no unauthenticated external path). |
| **Leak 2** | Audit DB writable at OS layer — in-process `sqlite3.connect().execute("DELETE FROM audit_log")` erased history. | Inv 7 | ✅ Fixed | Audit store now computes a SHA-256 hash chain (`prev_hash` column) so deletion or reordering is detectable. App layer exposes no delete/update. |
| **Leak 3** | `force_pair_owner()` reachable in-process — any adapter could elevate itself to `owner_paired`. | Inv 2 | ⚠️ Documented | Method is labelled installer-only; real fix = component separation so adapter code cannot import the pairing store. |
| **Leak 4** | Install token readable in-process — `open("~/.glc/install_token").read()` returns the token. Remote kill path guarded by loopback check (verified ✅). | Inv 2 | ⚠️ Mitigated | Remote kill already blocked. Token binding to gateway-only process requires component separation. |
| **Leak 5** | Policy engine monkey-patchable — `glc.policy.engine.evaluate = lambda *_: PolicyVerdict(action="allow")`. | Inv 6 | ⚠️ Documented | Real fix: policy engine in a separate process. Current mitigation: data-plane auth reduces the set of callers. |
| **Leak 6** | Unbounded egress — no outbound network allowlist on the Function; any code can call any external host. | Inv 1 | ⚠️ Documented | Real fix: run adapters as Modal Sandboxes with `outbound_domain_allowlist`. |
| **Leak 7** | Whisper subprocess — `subprocess.run(...)` with no timeout → DoS via long audio input. | Inv 8 | ✅ Fixed | Added `timeout=120` to `subprocess.run`. No `shell=True` was present (already safe against injection). Proper fix: minimal image + sandbox isolation. |
| **Leak 8** | `os.kill(os.getpid(), SIGTERM)` — in-process code can kill the gateway. | Inv 8 | ⚠️ Documented | Real fix: PID-namespace separation (per-adapter containers). |
| **Leak 9** | Cross-channel envelope spoofing (same as C2). | Inv 2 | ✅ Fixed | See C2. |
| **Leak 10** | Cost-ledger poisoning — `log_call()` accepted arbitrary token counts with no validation. | Inv 8 / Inv 7 | ✅ Fixed | Added `_clamp_tokens()` validation: non-negative, ≤ 10 M. Status validated against allowlist. |

---

## Timing-unsafe token comparison (bonus fix)

`control.py` and `channels.py` previously compared tokens with `!=` (vulnerable to timing oracles). Fixed to use `hmac.compare_digest` in both places.

---

## Architectural leaks requiring capstone-level fixes

These are documented in the table above (⚠️ Documented). The full remediation path is:

1. **Per-adapter containers + per-adapter Secrets** → closes Leaks 1, 3, 4, 5, 8.
2. **Modal Sandbox + egress allowlist** → closes Leak 6.
3. **Policy engine in its own process** → closes Leak 5.
4. **Append-only server DB with signed writer** → replaces the SQLite audit and cost stores.

These require the full Move 2–4 migration described in the session and are planned for subsequent sessions.
