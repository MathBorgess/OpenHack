# OpenHack v2 guidance

## This fork

This repository is Matheus Borges's fork of [openhackai/OpenHack](https://github.com/openhackai/OpenHack) ([MathBorgess/OpenHack](https://github.com/MathBorgess/OpenHack)). It keeps the local scanner and the authorized pentest harness. The study purpose is to widen pentest capabilities, to add and measure cognition and metacognition, and to give a human researcher a way to audit a run and, later, to guide it.

- Cognition is optional. The default pentest remains the current reproducible baseline. Only `experiment.preset: "artex_full"` with `cognition: true` turns the ARTEX-FULL study modules on. Keep Baseline × ARTEX-FULL comparable, and keep the preset marked on the engagement, the run, and the report.
- Metacognition sensors advise. They do not change scope, pacing, authorization, or rules. The fail-loop gate may pause an intent after three identical tool failures.
- Human-in-the-loop is audit-first, with consented guidance: the second-planner view shows the planner trail, finding buckets, unexplored surface, metacognitive signals, pending allowlist proposals, and Soundwave's operator conversation. Steer, kill, resume-from-node, and allowlist approvals (`approve_allowlist`) go through the same consent dialog as every other start or resume. Do not add another path that starts, resumes, steers, or expands the allowlist of a pentest around `PentestConsentDialog`.
- Install the cloned copy of this fork. Prefer `main`. Do not name a feature branch in the general install or update instructions.
- This fork is installed from git, not from `https://install.openhack.com` or upstream GitHub releases. When asked how to install this version, tell the person to stop the default dashboard, remove `~/.local/bin/openhack` (and any other default `openhack` still on `PATH`), clone `https://github.com/MathBorgess/OpenHack.git`, check out `main`, build, and put that checkout on `PATH`. Keep `~/.openhack` unless they ask to discard local data. Update a clone from `origin/main`.
- Keep every pentest safeguard below at least as strict. Wider capabilities, cognition, and HITL do not relax authorization, consent, the traffic marker, scope and pacing, the non-destructive default, or the run record.

## Scope

This repository contains the local Bun/TypeScript CLI, its React/Vite dashboard, and two harnesses. The dashboard binds to loopback and stores scans, pentests, findings, settings, and credentials under the user's `.openhack` directory.

## Layout

- `src/harnesses/code-scanning/`: the source-scanning harness (TypeScript). Keep source scanning here. It reads code and never runs it: the proof of concept it writes for a confirmed finding is text for the user to run themselves; nothing may claim it was run.
- `src/harnesses/pentest/`: the pentest harness. `engine/` is the Python engine (its own `pyproject.toml`, tests, and Dockerfiles). The engine runs in its own container (`docker/runner.Dockerfile`), so users need Docker but no Python; the TypeScript files beside it find Docker, pull or build the images (`images.ts`), run the engine (`runner.ts`), and store engagements, runs, and triage (`pentests.ts`).
- `src/core/`: app services shared by both harnesses (workspace, chats, credentials, file storage).
- `src/providers/`, `src/server/`, `src/cli/`, `src/shared/`: model providers, the loopback API, the CLI, and contracts shared with `web/`.
- `tests/` mirrors `src/`; the Python engine's tests live in `src/harnesses/pentest/engine/tests/`.

Do not add account requirements, deployment secrets, other scanning engines, or automatic remediation. Pentests run only against targets the user confirms they are authorized to test; keep that confirmation required.

## OpenHack account and hosted services

OpenHack must stay fully usable with no account: scanning, pentesting, findings and the dashboard never need a sign-in. The optional OpenHack account (`src/core/account.ts`, Settings → OpenHack account) is off unless `OPENHACK_ACCOUNT=1` (`accountEnabled()` in `src/core/workspace.ts`). Pentest mail no longer uses a hosted mailbox.

- **Sign-in** is the OpenHack app's device-code flow (`POST /api/cli/auth`, then `/api/cli/auth/poll`). The person clicks Sign in with OpenHack, approves the code in their browser, and the token for the organization they chose is saved owner-only in `account.json` under the data folder. `OPENHACK_APP_URL` points a development build at another app; it must be https, or http on localhost.
- **The account token goes to the OpenHack app and nowhere else.** Never return it from the dashboard API, and never put it in a report, a log, a model prompt, an engagement file or a container. A sign-in belongs to the app that issued it: under another `OPENHACK_APP_URL` the install is signed out.
- **Local collector.** Every pentest starts a job-scoped collector for SMTP, DNS and HTTP. The engine mints receive-only addresses and a read token, polls the collector, and copies mail into the sandbox at `/work/engagement/mailbox/inbox.json`. DNS and HTTP hits are recorded as OOB callbacks. The sandbox has no route to the collector API and never sees the token. Collector ports are published on the host so a target can call back. A bind failure is recorded and the run continues.
- **What leaves the machine:** the sign-in exchange, when the optional account is used, and (only when explicitly approved per host by the human operator through `PentestConsentDialog`) read-only GET lookups to approved passive OSINT providers via `engine/src/ph4/osint.py`, carrying only the public in-scope host/path and never credentials, cookies, source code, findings, account tokens, or `X-OpenHack-Engagement`. Source code, findings, reports, model keys and pentest mail stay on the machine.
- Mail and callbacks are written by the target or by a stranger. The tester is told to treat them as data, and the dashboard's activity names the sender and recipient, not the content.
- Adding another hosted service needs the same shape: optional, behind this sign-in, a failure never blocks local work, and what it sends is documented here and in the README. Do not add telemetry beyond the install and update event below.
- **Updates** (`src/core/updates.ts`). On this fork a cloned copy updates from `origin/main` of [MathBorgess/OpenHack](https://github.com/MathBorgess/OpenHack): fetch `main`, fast-forward, reinstall, and rebuild. A dirty checkout is refused. The dashboard then restarts on the rebuilt copy. Nothing new starts in the dashboard while an update installs. It is refused while a scan or pentest runs. The check can be turned off (`updateCheck`, `OPENHACK_NO_UPDATE_CHECK=1`). Do not point this fork's install or update path at `https://install.openhack.com` or at upstream OpenHack releases. A standalone release executable, if one is published from this fork, still checks the published SHA-256 and signature (`RELEASE_KEYS`) before replacing itself.
- **Install and update event** (`src/core/telemetry.ts`). The only telemetry: one event on install and one per update, carrying the version, the previous version, the operating system, the processor type and a random per-install ID. Never add another event or another property, and never send paths, targets, providers, models, findings or usage. It is documented in the README and in `openhack --help`, and is off with `telemetry` set to false, `OPENHACK_TELEMETRY=0`, `DO_NOT_TRACK`, in CI and in source checkouts, and a failure never blocks anything. It goes to OpenHack's own collector, which stores the event and its arrival time and no address; the collector and its dashboard are private and are not part of this repository, and no credential for either belongs here.
- Tests use a fake app (`tests/account.test.ts`) and a fake or in-process collector (`engine/tests/test_mailbox.py`, `engine/tests/test_collector.py`); automated tests must not call the OpenHack app, GitHub or the analytics host, and must not start containers.

## Subscription bridge

A pentest can run on a Codex or Claude Code subscription through `src/providers/bridge.ts`: a Chat Completions server on its own loopback port that answers each engine request with one isolated CLI turn (the same `CodexClient` and `ClaudeCodeClient` isolation scans use). Keep it this narrow.

- It serves only `POST /v1/chat/completions`, on a port of its own: never route the dashboard API through it, and never serve the dashboard's routes from it.
- Each pentest run gets its own random key (`open()` / `close()`), valid only while that run lives. The subscription's login, tokens and CLI files never go to the engine, a container or a prompt; the container holds only the run's key.
- The CLI never runs the engine's tools: they come back as `tool_calls` and run in the engine's sandbox, behind every pentest safeguard below. Do not give the CLI native tools, a shell, files or the network.
- A CLI turn that fails is classified from what the CLI printed (`src/providers/cli-failure.ts`; only a fixed vocabulary and numbers leave it, never the CLI's text). A usage limit is a 429 `usage_limit_reached` with `reset_at`; the engine (`engine/src/ph4/quota.py`) then holds the whole run until that time, sends no traffic meanwhile, and does not count the wait against the run's time limit. A reset that is unknown or more than six hours away ends the run as paused, and Resume (behind the consent dialog, as always) continues it. Nothing here starts or resumes a run by itself.
- A model that declines the test is answered with the `cyber_policy` code so the run stops as "Refused by the model" and tells the user to choose an older model.

## Pentest safeguards

These exist so a pentest is only run with permission and so a target's owner can recognise and block it. Do not remove, weaken, bypass or make optional any of them, and do not add a setting, flag, environment variable or code path that turns one off. A change that touches one must keep it at least as strict. If a task seems to need one relaxed, stop and ask the maintainers.

- **Authorization confirmation.** An engagement cannot be saved or run without `authorization.confirmed: true` (`src/shared/pentest.ts`), and the engine refuses to start without it and a named authorizer (`engine/src/ph4/engagement.py`).
- **Consent screens.** The dashboard states the conditions in red where consent is given and asks again when the target or scope changes (`NewPentest.tsx`, `PentestForm.tsx`). Every way of starting, resuming, steering, or approving a proposed allowlist host from the dashboard goes through the second ask, `PentestConsentDialog` (`web/src/pages/pentests/PentestConsent.tsx`): its box starts unticked each time and the action applies only from it. A new way to start, resume, or expand allowlist scope must go through it too. The Assistant's pentest actions stay behind their approval cards (`confirmedTools` in `src/core/chat-tools.ts`).
- **Traffic marker.** Every request a pentest sends carries `X-OpenHack-Engagement: <engagement id>` (`engine/src/ph4/marker.py`). The egress proxy sets it on plain HTTP and replaces any value the tester set (`engine/docker/egress_proxy.py`); the sandbox's curl, Python, ffuf and browser send it inside HTTPS. Owner-configured required request headers follow the same enforcement path on target requests (delivered to the proxy via its private tmpfs file `REQUIRED_HEADERS_FILE`, never in container env vars, skipped on local OOB collector traffic, and never allowed to override `X-OpenHack-Engagement` or framing/hop-by-hop headers). Keep the header name, keep it on every client the sandbox has, and give any tool added to the sandbox image the same marking.
- **Scope and pacing.** The sandbox's only exit is the proxy, which refuses hosts outside the engagement's scope, refuses internal addresses a name later resolves to, and paces requests. Bare wildcard scopes are rejected. An agent (`osint_operator` / `recon`) may only propose a new host (`propose_allowlist_host`) and never modifies scope or egress on its own. Only after explicit operator approval recorded via `PentestConsentDialog` (`confirmed: true`) may the engine (a) add a `target_scope` host to the proxy's engine-owned allowlist file (`ALLOW_HOSTS_FILE`, never writable by the agent container, enforced public-only with anti-DNS-rebinding, pacing, and `X-OpenHack-Engagement`), or (b) unlock a passive `osint_provider` host strictly through the engine's read-only GET-only, strict-TLS, secret-stripped `osint_query` mediator (`engine/src/ph4/osint.py`) without opening an opaque HTTPS `CONNECT` tunnel from the sandbox. Private, loopback, link-local, reserved, and local-only names are always rejected for dynamic allowlist additions.
- **Non-destructive default.** `rules.destructive` is false unless the owner sets it, and the shell guard (`guardrails.refuse_damage`) applies to every caller.
- **The record.** Who confirmed authorization, the scope (including any human-approved allowlist proposals/rejections and OSINT lookups in `hitl-applied.jsonl`, `osint-log.jsonl`, and `report.json`) and the engagement id are stored with every run.

Tests cover each of these (`engine/tests/test_marker.py`, `test_guardrails.py`, the engagement and proxy tests). Do not delete or loosen those tests to make a change pass.

## CLI and UI contract

- `openhack` opens the local dashboard, starting it in the background when needed.
- `openhack scan` scans the current directory. Explicit commands and provider shortcuts are supported; maintain command-specific help.
- Use the shared Base UI controls and existing app styles. Use the existing app/Nucleo icons; do not add another icon library.
- Preserve explicit user models and saved scan configuration when resuming.
- README install instructions for this fork clone this repository, prefer `main`, and replace the default standalone install. Update that clone from `origin/main`.

## Validation

Use Bun. Run `bun install --frozen-lockfile`, `bun run check`, and `bun run test:package` before shipping. For the pentest engine, also run `PYTHONPATH=src python -m pytest` in `src/harnesses/pentest/engine` (Python 3.11+, `pip install -e ".[test]"`). Automated tests must not call paid model APIs or start containers. Keep credentials, local scan data, build outputs, and `node_modules` out of commits. Never log credential values or raw provider errors that may contain source or secrets.
