# Read-only run audit

Open **Pentests → run → Audit**. For a run with cognition enabled, the header and the graph's **Second planner** panel also link to the audit. The page has no run controls. The local API serves the planning view at `GET /api/pentests/:id/runs/:runId/orient`.

## Post-run review in Audit → Auditoria MAST

Open a completed, failed or cancelled run with a recorded finish time. Queued, running, paused and still-finalizing runs have only the planning view. The dashboard prepares a report in memory after finalization and reads archived runs on demand through `GET /api/pentests/:id/runs/:runId/mast`. It checks eligibility on both sides of the read. No run records are written. The last eight projections may be reused while their source files remain unchanged. If a file changes during analysis, retry the read.

The 14 modes follow [Cemri et al., Why Do Multi-Agent LLM Systems Fail?, Appendix A](https://proceedings.neurips.cc/paper_files/paper/2025/file/b1041e52d3be19f0a9bc491657488e4a-Paper-Datasets_and_Benchmarks_Track.pdf#page=24). The rules below are local triage heuristics. They have no measured precision or recall. Study prevalence does not predict the distribution in a run.

Choose a classification and mode. **Indício** flags a mismatch to investigate. **Contexto** identifies potentially useful records. **Sem indício** applies only to an explicit, comparable check that agreed. **Dados insuficientes** describes missing evidence. Counts are modes per filter. A mode with different episodes can appear in multiple filters. Select an episode to see its provenance, an alternative explanation, the next question and a regression test.

| Group | What the reader checks | Limits |
| --- | --- | --- |
| FC1 · System design | 1.1 task closures, 1.2 role changes, 1.3 reopening after completion, 1.4 context pressure, 1.5 segment endings and explicit stop conditions | Reassignment, retries, context pressure and interruption need independent review. |
| FC2 · Coordination | 2.1 continuity after cancellation, 2.2 clarification requests, 2.3 stage changes, 2.4 cited information, 2.5 contributions with matching sources, 2.6 linked decisions and assignments | The archive provides examples for inspection. An ID match alone cannot establish that a message was understood, ignored or acted upon. |
| FC3 · Verification | 3.1 early stops and unmet mandatory criteria, 3.2 incomplete or partial verification, 3.3 verdicts against an independent reference | Compare subject, version and conditions. Partial verification may be explained by a cancellation. |

For 1.3, require an intent previously recorded as complete and reopened under the same ID. An exception needs a new relevant source before reopening. A unique cited source first recorded between closure and reopening changes the alert to context, pending manual review of relevance. Missing or ambiguous citations remain visible. Matching inputs and outputs across attempts can coincide during recovery. The reader checks equality locally and discards the comparison keys. Only an unambiguous matching task and closure link attempts across journals.

Line numbers count physical lines including unreadable lines. Relative clocks may reset across segments. Some modes summarize multiple observations with representative references. Each mode displays up to 50 episodes, prioritizing alerts. The source summary distinguishes absent files, unreadable files and invalid JSON. The reader accepts at most 64 MiB each for events and the report, 256 MiB each for the transcript and planner journal. Optional structured `termination` and `verification.comparisons` fields can support direct checks if supplied. Older archives may lack these fields entirely.

**Parecer humano** records an independent verdict and required explanation for a run, mode, episode and source revision. Each save appends to this browser profile's local storage on this origin. The revision identifies the input bytes and reader version. It does not authenticate the author or prove integrity. Other browsers or ports do not share this history. Clearing site data removes it. Export the run's reviews as JSON before clearing storage. Avoid entering secrets and review free text before sharing. No verdict or note is sent back to the agents.

### Optional provider diagnosis

Local triage runs automatically. For a closed run, Audit starts with the provider and model from Settings. **Alterar provedor e modelo** lets you select a connected provider and a model for this run's audit. Opening the selector can request a model list. Custom endpoints also accept a model ID. **Aplicar** remembers this choice in this browser for this run and loads a matching saved diagnosis. It leaves the run configuration and global Settings untouched. **Usar padrão do OpenHack** restores the current Settings choice.

Only **Gerar diagnóstico** or an explicitly authorized retry requests an engineering review. Check the provider and model before clicking. Provider quotas or charges may apply. Changing models, opening the page, refreshing and reading a saved review do not generate a new diagnosis.

The provider receives the terminal outcome, source coverage counts, fixed MAST descriptions and allowlisted aggregate measurements for up to 24 episodes. One episode per represented mode is selected first, then additional examples, with alerts ahead of context within each group. Temporary evidence labels such as `E1` replace local references. Journals, file paths, run IDs, target names, findings, source code, credentials, commands, chats and human notes stay out of the model input. No tools are available. An archive with no eligible episodes requires no diagnosis.

The response prioritizes up to three review hypotheses. Each includes an alternative explanation, a proposed design change, a synthetic test and an acceptance criterion. Use **Conferir evidências** to open the local episode. Validation checks the response format and reference links. A human still needs to assess the causal claim and decide what to change.

The loopback route `/api/pentests/:id/runs/:runId/mast/diagnosis` reads local status on GET and accepts explicit consent bound to the current revision and provider configuration on POST. Local receipts under the engagement's `mast-reviews/` folder prevent duplicate calls. Changes to source data or a different model require a new decision. Failed or uncertain requests are never automatically replayed. Check provider usage before authorizing a retry. Generated diagnostics are stored separately from the run archive and browser-local human verdicts.

## Live and Trace Inspector

Open **Pentests → run → Live** to follow the run. The starting point uses the run clock and the first available graph label. The current focus comes from recorded activity and the desired outcome comes from the first referenced ORIENT mandate. Missing goals stay empty. A request for review stays visible even while looking at an earlier event. **Review evidence** lists the current requests and links to the existing controls in Overview. Live cannot answer a request, change scope or send an instruction.

- The trace and graph share one read-only snapshot from `GET /api/pentests/:id/runs/:runId/live`. The browser polls three seconds after the previous read finishes while the run is active. Concurrent readers share a three-second server cache. A failed refresh keeps the last snapshot and displays a warning.
- Select an agent or search the recorded fields. A mark shows an event and a bar spans a recorded duration. **Pause view** holds a snapshot locally. **Replay 60s** plays the last minute of records at four times normal speed. Drag the cursor or use the arrow keys to inspect one instant. **Back to live** picks up the latest snapshot.
- Select an event to see its graph neighborhood. Select a node to locate a related record. Solid edges come from the graph journal. Dashed edges come from matching references. The compact graph shows up to four direct neighbors. Use the **Graph** tab for the wider view.
- Choose **Open full turn** or **Trace → Trace Inspector** to read the captured message, provider summary, structured calls and available results. Search the current view, copy a field or download the selected sanitized record as JSON. **View graph at…** returns to that instant. The existing Trace view remains available.
- Operator receipts and explicit references to operator facts are separate evidence. A later action alone cannot establish that an instruction was delivered, used or responsible for an outcome.

The ARTEX audit clock records UTC for new transcript events. Baseline keeps its existing format. Live retains undated events for inspection and omits them from timed replay. Old timestamps can have only second precision. The reader groups events that share a timestamp. Unknown result times stay out of historical frames. Elapsed testing time can exclude pauses and cannot establish a UTC timestamp.

## Plan

Open **Pentests → run → Plan** to read a run of either preset as a pentest plan: scope and rules, what happens now or how it ended, seven phases with an entry and an exit, decisions, findings with their impact, the order of the fixes, changes on the target, residual risk, and limits. The page has no run controls. The local API serves it at `GET /api/pentests/:id/runs/:runId/plan`.

- Each statement shows its basis. **Observed** comes from an engine record. **Inferred** comes from a model or a rule. **Declared** comes from what someone typed. **Unknown** means that nothing was recorded.
- A phase shows **Met** only when the run recorded the signal for it. A missing signal shows **Not recorded**, never a pass. A task counts as closed with a verdict only when the verdict cites evidence. Baseline records no verdict per task.
- A recon gate that timed out shows **Not reviewed**. An approved host shows that it was approved on this computer, beside the declared authorizer. The record does not identify the person who clicked.
- A host or path excluded in the notes is an instruction to the tester. The proxy does not block it.
- A finding is **Confirmed** only when the validator confirmed it. **Marked resolved** is set by hand and is not a retest.
- While a run works, the page uses the events in memory and never reads its container. Tools, traffic and coverage appear when the run finishes. After a Resume, some records describe only the first or the last part, and the page says which.
- Commands, request and response bodies, proof output, query strings, usernames and passwords are not sent to the page. The run's raw error stays in Overview.

### Threats and trust boundaries

**Data flow and trust boundaries** lists who reached what, and seven fixed boundaries. **Threats (STRIDE)** places each threat by route group and letter. Select a threat to read its path from attacker to impact, what speaks against it, what is missing, and links to its finding, its task and its trace. The links use keys that do not change when records arrive.

- An ARTEX-FULL run can record its threats while it works (`threat_model`). Without that record, as in Baseline and older runs, findings, tasks and coverage are classified afterwards with `threat_catalogue.json`, and the page says **Reconstructed afterwards; it did not guide the tests.** The page never predicts a threat. A route group without an attempt has a dash, which does not mean that there is no risk.
- A boundary answers two questions. It exists when a record shows it, and otherwise reads **Not established**. It held only when a threat on it has **No effect observed** and no other threat on it is a lead or inconclusive. **Held on some routes, others not conclusive** covers that case. **Tried, not conclusive** means that there was an attempt without a usable result.
- A threat's state comes only from the records:

| State | What the records must show |
|---|---|
| Confirmed | A validated finding. The page also says whether a proof ran and worked. |
| Lead | A finding that was not validated or not proven, or a task that reported a candidate. |
| Being tested | A linked task that is waiting or running, while the run works. |
| No effect observed | A task's verdict that cites the refused request, both saved requests matching the comparison (method, host, path, status and account), two different accounts with the same recorded role, and one of them allowed as the control. Every route tried must have this. One comparison without a clean answer, a blocked or unfinished task, or a rejected report keeps the threat **Inconclusive**. |
| Inconclusive | An attempt with any of those pieces missing. The reason is shown, with how many routes had a result. |
| Not tested | No recorded attempt. |
| Excluded by the rules | Denial of service, when the run recorded the non-destructive rule and nothing tried it. |
| Not verifiable from here | Repudiation. It needs the target's own logs. |

- A comparison between two roles stays **Inconclusive**: roles are free text, so the record does not say which one is higher.
- Only the account comparison records enough for **No effect observed**. A closed task or a line in the coverage record is never enough for another kind of threat.
- Coverage names no host. A row gets a host only when the run had exactly one. An access control attempt is placed only when a second account and an object id show which boundary it tested. The others are counted under **Not placed**.
- **Not anticipated by the model** lists findings with no CWE, with a CWE that the catalogue has no rule for, or with a CWE that fits both a read and a write. Nothing is forced into a row.
- A task linked by its weakness and route is marked **Inferred**. When it names only a path, it gets a host if exactly one host is known to have that route group. A record that kept a host without its port joins the one known address of that host, or says that the port was not recorded. Saved requests appear only as ids.
- The page sends 200 threats, 100 flows and 50 route groups, and shows the totals. It sends more threats only when the other tables link to them. Flows from findings, callbacks and accounts come before plain mapping rows.
- `PentestThreatModelEvent` in `src/shared/run-plan.ts` is the shape of that record. Every field is optional to the page. It carries no state, so it cannot mark a threat as tested or closed.
- A recorded threat also shows its attacker profile, why it is plausible, KEV and EPSS for its CVEs, and the scanner leads, CVEs and hypotheses linked to it. Those are candidates: they never change the threat's state. KEV and EPSS describe the CVE in general, not the target.

### Objectives and technical inventory

Both come from the last `pasta_scope` record of an ARTEX-FULL run. Without it they read **Not recorded**.

- **Compliance** lists only frameworks that the notes name. A name does not mean that the run checked it.
- **Technical inventory** lists hosts, API groups, components with the version that was seen, kinds of sensitive data, and recon gaps. Lists send up to 50 entries and show the total. An empty list reads **Not recorded**, never zero.

### Impact, order of the fixes and residual risk

- **Impact** opens under a confirmed finding. The asset is **Observed** when the route answered during the run. Data is a kind that the inventory recorded on the same route group, which does not show that it leaked. An objective or requirement is linked when it shares at least two words with the finding, and those words are shown. Frameworks are only named. The consequence is the wording of the threat catalogue, marked **Inferred**. The tester's free text about impact is not sent to the page.
- **CVSS** shows the vector and who wrote it when the report says so (`cvss4.origin`: `validator` or `rule`). Otherwise it reads **Vector origin not recorded**.
- **Order of the fixes** compares one factor at a time: the mark set by hand, certainty, rating, proof, who can reach it, declared objectives, exact CVSS score, severity, then id. Each position names the factor that decided it. A score counts only when the validator confirmed the finding. An issue that a retest reproduced counts as open. The order changes no severity.
- **Attack tree** comes from the last `attack_tree` record. The threat's drawer shows it as a table, or as a diagram of the same steps. Below it are the preconditions that are met, missing or not settled, and the disproven branches with the evidence against them. CAPEC and MITRE ATT&CK show only when the record has their ids: they come from public lists for the weakness, not from the target. The state of a step is not a verdict on the threat. Without a record the tree reads **Not recorded**, and the path from attacker to impact stays.
- **Changes on the target** come from `target_change` records. What the tester says is **Inferred**, and a write seen in a request is **Observed**. Cleanup reads **Undone, according to the tester**, **Cleanup pending** or **Cleanup not known**. Nobody checks it.
- **Residual risk** always shows, also for a run without a finding. It has open confirmed risk, risk not ruled out, and what the run could not see. A confirmed finding leaves the first group only when it is marked resolved and a retest did not reproduce it. Retests of issues from earlier runs are listed there with any result, because a retest alone closes nothing. An unproven finding under a threat that another finding confirmed has its own line in the second group.

### Export

**Export plan** saves one Markdown file, `openhack-plan-<run id>.md`. The browser builds it from the same object that the tab shows, so nothing is sent, written on the server or changed in the run. The engine's own `report.md` stays as it is and remains the place for requests, responses and proofs.

- The file follows the seven stages of PASTA. A table at the top says what the run has for each one. (1) Engagement overview, scope in and out, objectives, methodology and editions, rules, authorization. (2) Technical inventory. (3) Data flow and trust boundaries. (4) STRIDE threats with their evidence. (5) OWASP coverage and findings. (6) Attack trees with what they still need, phases, the layered order of the tasks marked as a comparison, and decisions. (7) Business impact, remediation in order and retest, cleanup and changes, residual risk, limits and missing records. Each statement names its basis in words. A file made during a run says that it is a snapshot.
- **OWASP coverage** counts the listed threats by state for each Top 10 category and each Web Security Testing Guide test that the threat catalogue uses. It counts threats over the page's limit too. It is never a percentage, and an id beside a threat does not mean that the test was carried out.
- The notes given to the tester stay out unless you tick **Include the notes**. The box starts empty each time. The exclusions come from the notes, so without them the file only says how many lines read like an exclusion. The lines are found by their wording, and a list below such a line counts too. The file and the tab say that the notes may hold others.
- Business objectives and security requirements declared in the notes follow the same choice. Without the notes, the file only says how many there are. Framework names stay in.
- A suggested fix keeps its lines and its code, up to 4,000 characters. A longer one is marked as shortened. A finding that nobody marked reads **Open. Nobody has marked it**.
- Recorded text is escaped. It cannot become a link, an image, HTML, a heading or another table cell. Addresses, paths and emails appear as code, because many viewers link them even when they are escaped.
- Review the file before sharing it. Redaction covers known secrets and recognized patterns only, and a title or a task name can still describe the target.

### Preview before a run

The last step of **New pentest** has a folded **Plan preview**. It is the same page, marked **Draft. Nothing has run.**, built in the browser from your answers and the defaults that the server would use. It shows the scope, the rules, what each phase does and the trust boundaries that your test accounts point to. Data flow stays unknown until recon maps the target.

The preview confirms nothing. The authorization box and the consent dialog are where they were, and both are still required. The preview never shows a username, a password or a header value. On a narrow screen the whole step scrolls, and the authorization follows the preview.

## Tasks and human review

Open **Pentests → run → Tasks**. The review queue and its graph use the same sanitized snapshot as Live. The queue starts in descending order of recorded priority. Missing priorities sort last. A task stays selected as its rank changes.

- **Hypotheses** lists the recorded alternatives. Expand one to read its public rationale, inspect cited evidence and open its source in Trace. The discarded count includes explicit rejections and falsifications. A closed status alone tells you nothing about the conclusion. Unavailable references and missing public explanations stay visible as gaps.
- **Evidence** opens individual graph records. The task trace uses explicit links between records. **Agent turns across tasks** opens the worker’s run history when there is no task-specific turn. A shared worker alone cannot assign a response to a task.
- **Superseded** means that the Planner replaced a waiting task with another one. It is a final state and appears under **Closed**. It does not mean that the task was tested or that nothing was found. **Superseded by** opens the replacement. A task that a worker is testing cannot be superseded.
- **Evidence added** means that the Planner proposed the same work again with new evidence. The waiting or running task kept its state and focus and received the evidence, so no second task was created. The line says how many additions no worker received. The worker gets each addition at its next turn. When the task ended first, the line says what the engine did with the rest: passed it to the task that continues this one, opened a follow-up, or set it aside. A task takes up to 40 pieces of evidence this way. Later proposals are then refused with that reason. The notes of an addition stay out of Live and Tasks because they can repeat text from the target.
- **Follow-up of** means that the engine opened closed or disproven work again, as a new task whose id ends in `-r1` or `-r2`. The first task keeps its conclusion. The line gives the reason: a new valid credential with a recorded request sent with its session, a request from another account type to the same endpoint, or a different status for the same account type. Throttling, server errors, email codes and written explanations are not reasons. When a worker reopened a disproven hypothesis with the same proof, the line says *a reopened hypothesis*. Each task or hypothesis gets at most two follow-ups, counted across resumed runs. A request that the first attempt itself recorded is not a change. Evidence that reached a task too late is checked once by the same rule.
- **Added by worker** means that a worker, not the Planner, created the task. The line opens the task it came from and says how many steps it is from the Planner's task.
- **Layered score** comes from `priority_shadow` records. It is a comparison only: it does not decide the order of the tasks yet, and the queue ignores it. Layer 1 is the operator's choice, 2 is proof of a finding and 3 is the score. The parts are shown as the engine wrote them. A task shows the last comparison that names it, with what each order picked. The queue's footer counts how often both picked the same task. A record with one task was no choice, so it is not counted.
- **Threats** and **Attack tree** show the threats that the task names, its branch from the top of the tree, and the preconditions on the way. A precondition of an alternative way is left out. CAPEC and ATT&CK badges follow the same rule as in the Plan. Without a record, the task says so.
- **Comment** links a review to the selected hypothesis. Choose **Note**, **Hint**, **Correction** or **Requirement**. The default scope is the selected task. Choosing a named agent or the whole run also shows the annotation on other matching tasks. **Review priority** previews the previous and proposed values. **Save priority** reorders your queue from P10 to P1 and preserves the recorded value.
- Each save adds a separate local record. Inspect it under **Reviews** in the task trace, in **Trace → local reviews** or in Live. These entries never advance the run clock or appear in timed replay. A saved review stays in the browser. It cannot answer a pending operator request, send a prompt or change the execution order.
- **Send to run** also delivers a review to the running agents. It appears while a run with cognition is live, and each send asks for consent again. **Note** is always private. The server matches the task's public key to its graph record, so the browser never receives the raw ID.
  - **Hint**, **Correction** and **Requirement** become a pinned operator fact. The Planner reads it on its next cycle. The worker on the task, the named worker or every worker receives it on their next turn, depending on the scope. A worker that takes the task later or after a Resume receives it too. The text is guidance: it cannot change scope, authorization, pacing or rules.
  - **Review priority** changes the execution order of a task that is still open. The engine refuses it once a worker has claimed the task. The Planner cannot override a priority you sent.
  - The status moves from **Queued** to **Accepted** or **Refused**, then to **Delivered to** a named worker. The engine applies commands within about two seconds during testing, even while the Planner waits for its model. A Planner reply that was already being written cannot undo a kill or another decision about the same task, and the Planner cannot bring a killed task back under another name. If you kill a task and resume it while a worker is testing it, that worker stops at its next turn. Delivery means the text entered the worker's input. It does not show that the worker followed it.
- Reviews use local storage for this browser profile, dashboard origin, engagement and run. A different port or profile has separate storage. Clearing site data removes reviews. They are editable through browser storage and do not form a tamper-proof audit log. Avoid entering credentials or sensitive text. Redaction only covers recognized patterns.

### Moving between turns

Use **Previous turn** and **Next turn** in Trace Inspector to follow one identified agent across assignments. The separate event arrows step through individual records. Expand the events between turns to see what else happened. When UTC is missing, the Inspector keeps undated responses in transcript order, separate from dated records. **Back to Tasks** restores the selected task and its in-memory draft. In the Trace tab, expand a worker’s model row to navigate within the filtered transcript.

## Reading the evidence

- **Run diagnostics** links each count to a filtered list. A decision with no accepted actions can have zero proposals, rejected proposals or missing records. Inspect the cycle before assigning a cause. Skipped ticks, invalid replies and errors are separate from decisions.
- **Swarm** shows where worker time went, in one row per continuous stretch of testing. A batch or a resumed run adds a row. It gives the time to the first task, the share of worker time spent on tasks, idle time by reason, why workers exited, Planner refusals by rule, and tokens by role with the share of input read from cache. Quota holds and the time between a stop and a resume are not counted. A worker that finds nothing to claim exits as *no work* only when the Planner has answered since the last change. *No work planner in flight* means that a Planner call was running. *No work planner pending* means that the Planner had not answered for the latest changes, because its call was delayed, had not started or failed. *Spend limit* means that the budget was spent. *Other* tokens cover finding checks, command review and the operator conversation. A Planner call counts for the stretch in which it began, and other usage after a stretch ends counts for that stretch until the next one starts. Usage before the first stretch, and the final review and validation stages, are not included. *Task queue full* means that enough tasks were already waiting. *Task no longer waiting* means that a worker had taken the task or it had ended. *Replacement task not available* means that the named replacement did not exist or had ended. *Reopen limit reached* means that the Planner had already reopened the blocked task, or tested the closed work again, as often as it may. A stretch without a recorded end is measured up to its last activity. Runs recorded before these events have no Swarm section.
- **Planner cycles** joins the ledger to graph events by cycle ID. A tick without a graph node gets its own ID. Counts cover creations and actions on existing intents. A superseded task counts as an accepted action, separate from a kill, and its row names the replacement. **Merged** counts proposals joined to a waiting or running task that already covered them. They are neither accepted nor refused, and the row names the task and the evidence it received. A proposal that repeats a task and brings no new evidence is still refused as a duplicate. A cycle recorded before these states has none. The ranking shows only the entries present after the prompt budget was applied. The UI joins the extra evidence at read time so it stays out of the graph used by the agents.
- **ORIENT dossiers** compares adjacent saved revisions in numeric order. The diff ignores object key order and retains list order. A missing revision cannot be inferred from the surrounding revisions.
- **Worker depth** shows recorded turns per intent. Calls and results are matched by worker, turn and call ID. The cap is the assigned budget and finalization can add turns. Probe counts include only distinct evidence references that resolve to records. Endpoint counts come from the debrief or its linked probes. A pursued chain means a follow-up intent was linked. This does not establish that the work completed.
- **Tool coverage** counts deliveries per selection and invocations from completed tool events. The shell share uses all such events as its denominator. A request that never returned a result can still be visible in the turn inspector.

The final ARTEX team report checks fast-prune credit against the recorded turn count. It requires a concrete falsified claim, a positive count at most the larger of six or half the cap rounded down, and no termination by the cap. Declared early stops outside this bound are counted separately. Missing turn evidence earns no bonus. The live model-facing score is unchanged.

## Data and limits

The engine writes a cycle journal, revisioned ORIENT files, worker annotations on the transcript, compact events and an aggregate in the final report. The planning view in Audit requires a valid cycle journal. Post-run MAST review can use the other files independently. Live also works with the available transcript and graph events when a cycle journal is missing. It never reconstructs historical model output. Partial records are flagged. The planning view refreshes every five seconds during a run.

Provider summaries are optional. The inspector only shows summaries explicitly returned by a provider, plus visible assistant replies and preambles. It does not request private thinking. The inspector adds no text length limit to available sanitized messages, summaries or structured results. List titles are previews. Existing source cuts, missing logs and provider limits cannot be reversed. The run reader retains its 256 MiB limit per transcript or planner journal and 64 MiB for stored events. Secret-like fields, credential registration arguments and opaque command bodies are withheld. Planner tool results show receipt or refusal and the amount returned. The audit view omits shell and credential tool output. Text from files is displayed as inert text.

Treat the local run directory as sensitive even after redaction. Free-form prose can contain identifying details. Review it before sharing. Only an explicit diagnosis request contacts the configured model. The audit page never changes scope, starts, resumes or steers a run.
