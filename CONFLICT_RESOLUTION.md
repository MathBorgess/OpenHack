# PR Merge Conflict Resolution Protocol (OpenHack fork)

This protocol governs resolving merge conflicts in **this fork** —
[MathBorgess/OpenHack](https://github.com/MathBorgess/OpenHack), a fork of
[openhackai/OpenHack](https://github.com/openhackai/OpenHack). Read it alongside [AGENTS.md](AGENTS.md); where this
document and AGENTS.md disagree, AGENTS.md wins. The `/pr` skill supplies the body/report format (see §4).

## 0. Fork topology — read this before touching a conflict

This fork lives on a **study lineage** (ARTEX-FULL / "burst-cognition" cognition + metacognition + human-in-the-loop),
layered on top of upstream OpenHack. A PR that brings upstream work in (e.g. an upstream `main` redesign, new providers,
engine speedups) is a PR **from a different lineage**: our cognition and safeguard code exists **only on the fork side**,
so a naive three-way merge sees it only as deletions.

- **BASE = the fork branch** (the target: ARTEX-FULL/cognition + the pentest safeguards). It is authoritative for
  architecture and for everything in §1.2 and the Preserve List below.
- **HEAD = the incoming PR** (the upstream feature/fix to adapt onto BASE).
- **Never wholesale-merge an upstream head onto the fork branch.** It silently drops every fork-only file the upstream
  branch lacks (`experiment.py`, `metacognition.py`, `specialists.py`, `escalation.py`, `hitl.py`, `quota.py`,
  `osint.py`, `assets/auth_diff.py`, `assets/cors_probe.py`, and the web files `SecondPlanner.tsx`,
  `CognitionPanel.tsx`, `OtpPrompt.tsx`, `RequestLoginButton.tsx`, `cognition.ts`, …). **Import by cherry-pick** of the
  upstream feature commits, or by copying upstream's new/independent files, then adapt the overlap by hand.

## 1. Priority Hierarchy

When resolving conflicts between `BASE` (fork branch) and `HEAD` (incoming PR), strictly follow this order of precedence:

1. **Safety & Determinism.** Never hand-edit lockfiles, generated code, pinned image digests, or binary assets.
   Regenerate them from the resolved source (`bun install`, the engine's build, `images.ts` digests). Keep credentials,
   local scan/pentest data, build outputs and `node_modules` out of the result.
2. **Fork architecture & pentest safeguards are BASE.** Respect the fork's structural refactors, renamed symbols, API
   signatures, and — above all — the **pentest safeguards** and the **cognition/ARTEX-FULL** architecture. Adapt `HEAD`
   logic to match `BASE` patterns, never the reverse. **Do not drop or weaken any item on the Preserve List to force a
   clean merge.** A change that touches a safeguard must keep it at least as strict (AGENTS.md § Pentest safeguards).
3. **Dual-Intent Retention.** Preserve the functional requirements of **both** branches: keep `BASE`'s safeguards +
   cognition behavior **and** `HEAD`'s bugfix/feature. If they truly cannot coexist, escalate (§2) — do not silently
   pick one.
4. **Test parity + Baseline byte-identical.** Update and run tests so both behaviors coexist, and **prove the Baseline
   preset stays byte-identical** to the reproducible control (cognition off changes nothing) while ARTEX-FULL still
   works. See §3.4.

### 1.2 Preserve List — code that a merge must never drop or weaken

**Pentest safeguards (AGENTS.md § Pentest safeguards — keep each at least as strict):**
- Authorization confirmation (`authorization.confirmed: true` + named authorizer): `src/shared/pentest.ts`,
  `engine/src/ph4/engagement.py`.
- The **single consent path** `PentestConsentDialog` (`web/src/pages/pentests/PentestConsent.tsx`) — every start,
  resume, steer, allowlist approval, OTP, and `request_login` goes through it; its box starts unticked. Never add
  another path around it.
- Traffic marker `X-OpenHack-Engagement` on every client (`engine/src/ph4/marker.py`, `docker/egress_proxy.py`).
- Scope + pacing + anti-DNS-rebinding; agent may only *propose* an allowlist host (`propose_allowlist_host`); the engine
  (not the agent) applies it after consent.
- OAST is **engine-enabled only** (`docker/scan_wrap.py`), against the run's own local Interactsh server; public mesh
  refused.
- Non-destructive default (`rules.destructive` false unless owner-set; `guardrails.refuse_damage`).
- The record (who authorized, scope, engagement id; `hitl-applied.jsonl`, `osint-log.jsonl`, `report.json`).
- The **subscription bridge** stays this narrow (`src/providers/bridge.ts`; AGENTS.md § Subscription bridge): a
  per-run key, the CLI gets no native tools/shell/files/network, tools run in the sandbox. Upstream routes
  subscriptions a different way and **removes `bridge.ts`, `model-router.ts`, `cli-failure.ts`** — never import a
  provider-layer change that deletes the bridge.
- Their tests: `engine/tests/test_marker.py`, `test_guardrails.py`, the engagement/proxy tests — never deleted or
  loosened to make a merge pass.

**Cognition / ARTEX-FULL / burst-cognition (fork-only; upstream has none of these):**
- Engine: `experiment.py` (preset `baseline`|`artex_full` + `cognition` flag), `metacognition.py`, `specialists.py`,
  `variants.py`, `escalation.py`, `hitl.py`, `quota.py`, `osint.py`, `assets/auth_diff.py`, `assets/cors_probe.py`,
  and the planner's `cognition` gating. (`variants.py` is byte-identical to upstream today — preserve it, but it is not
  a live collision; the real both-sides collision is `RunGraph.tsx`, below.)
- Web: `SecondPlanner.tsx`, `CognitionPanel.tsx`, `OtpPrompt.tsx`, `RequestLoginButton.tsx`, `cognition.ts`, and the
  cognition overlays added to `RunGraph.tsx` (⚠ upstream redesigns `RunGraph.tsx` — 3-way).
- The **Baseline × ARTEX-FULL comparability** rule: cognition behavior stays gated behind the `cognition` flag so the
  Baseline is byte-identical to the control.

**Fork identity (AGENTS.md § This fork / § OpenHack account):**
- Install/update from git `origin/main` of this fork — never `https://install.openhack.com` or upstream releases.
- No account requirement, no new hosted service, no extra telemetry, no other scanning engine, no auto-remediation.

## 2. Mandatory Escalation Triggers (STOP & ASK THE MAINTAINERS)

Abort automated resolution and leave a summary on the PR (do **not** guess) if a conflict involves any of:
- **Any pentest safeguard** in §1.2 — authorization, the consent path, the traffic marker, scope/egress/pacing,
  OAST-engine-only, the non-destructive default, or the record.
- **Authentication, authorization, or cryptographic logic** (session capture/`inject_session_auth`, the subscription
  bridge and its per-run keys — never import a provider refactor that removes `bridge.ts` — the egress-proxy CA,
  credential storage).
- **Baseline comparability** — any resolution that could make the Baseline preset diverge from the control, or that
  ungated cognition behavior.
- Account/telemetry/hosted-service surface, or the install/update source.
- **Contradictory business logic** where both branches change the exact same conditional rule differently.
- **Scale:** more than **8 files** or **~200 lines** of overlapping *logic* changes (not counting trivial/formatting).

Escalation = finish the trivial/additive parts, then stop and ask the maintainers before touching the flagged conflict,
exactly as AGENTS.md § Pentest safeguards requires ("If a task seems to need one relaxed, stop and ask the maintainers").

## 3. Execution Workflow

1. **Gather context (identify intent on each side):**
   - Upstream (`HEAD`) intent: `git log --oneline <BASE>..<HEAD>` + read the PR description.
   - Fork (`BASE`) intent for a file: `git log --oneline <HEAD>..<BASE> -- <conflicted_file>`.
   - Fetch the PR head so both sides are diffable locally: `git fetch origin pull/<N>/head:pr<N>-head`.
   - Compute the **conflict set** (files *both* lineages changed — the real risk) against the merge base:
     ```bash
     MB=$(git merge-base <BASE> pr<N>-head)
     comm -12 <(git diff --name-only "$MB"..<BASE> | sort) <(git diff --name-only "$MB"..pr<N>-head | sort)
     ```
2. **Classify each conflicted file:**
   - `Trivial` (imports/formatting) · `Additive` (both needed, no overlap) · `Refactor Collision` (same symbol/API moved)
     · `Logic Collision` (same rule changed differently) · `Preserve Collision` (touches §1.2 — treat as §2 unless the
     fork side is clearly retained).
   - Pure upstream-only new files (not in the conflict set) are safe to copy in; files in the conflict set need a 3-way.
3. **Resolve & clean:**
   - Synthesize so `HEAD` features run cleanly **on top of** `BASE` structures and safeguards. Keep the fork side of
     every §1.2 item.
   - Leave zero conflict markers: `git diff --check` is clean.
4. **Verify (§3.4):**
   - Regenerate any lockfile/manifest that conflicted (`bun install`), rebuild.
   - Run the full suite: `bun install --frozen-lockfile`, `bun run check`, `bun run test:package`, and in
     `src/harnesses/pentest/engine`, `PYTHONPATH=src python -m pytest`. Automated tests must not call paid APIs, the
     OpenHack app, GitHub, the public Interactsh mesh, or start containers.
   - **Baseline proof:** confirm the cognition/ARTEX modules are still present and gated, the safeguard tests pass
     unchanged, and a Baseline (cognition off) run/fixture is byte-identical. If a test fails, decide whether the merge
     broke `BASE` or `HEAD` expectations and fix accordingly — never delete a safeguard test to go green.

## 4. Output Report Format

Resolution PRs use the **`/pr` skill** template (Summary / Evidence / Merge Danger). Fill it with these fork specifics:

- **Summary** — the smallest view that makes the merge clear: a file tree of resolved files, or a diff-sketch of the key
  adaptation (how `HEAD` was re-based onto a `BASE` signature/safeguard).
- **Evidence** — before/after of the verification suite: `bun run check` + engine `pytest` results, and the Baseline
  byte-identical check.
- **Merge Danger** — one-way vs two-way door; **Blast Radius** in one word. Call out every §1.2 item the merge touched.

Then append this resolution ledger:
- **Resolved Files:** each file + the strategy (e.g. *Merged imports + re-based HEAD handler onto BASE's
  `PentestConsentDialog` signature*; *took upstream `RunGraph.tsx` redesign, re-applied cognition overlays by hand*).
- **Imported upstream commits / copied files:** the cherry-picked commit SHAs or new files brought in.
- **Regenerated Artifacts:** lockfiles, build outputs, image digests rebuilt.
- **Verification Status:** the exact commands run and their results.
- **Confidence / Risks:** flag every non-trivial logic merge and every §1.2 touch for maintainer review; list anything
  escalated under §2.
