# Read-only run audit

Open **Pentests → run → Audit**. For a run with cognition enabled, the header and the graph's **Second planner** panel also link to the audit. The page has no run controls. The local API serves the same view at `GET /api/pentests/:id/runs/:runId/orient`.

## Reading the evidence

- **Run diagnostics** links each count to a filtered list. A decision with no accepted actions can have zero proposals, rejected proposals or missing records. Inspect the cycle before assigning a cause. Skipped ticks, invalid replies and errors are separate from decisions.
- **Planner cycles** joins the ledger to graph events by cycle ID. A tick without a graph node gets its own ID. Counts cover creations and actions on existing intents. The ranking shows only the entries present after the prompt budget was applied. The UI joins the extra evidence at read time so it stays out of the graph used by the agents.
- **ORIENT dossiers** compares adjacent saved revisions in numeric order. The diff ignores object key order and retains list order. A missing revision cannot be inferred from the surrounding revisions.
- **Worker depth** shows recorded turns per intent. Calls and results are matched by worker, turn and call ID. The cap is the assigned budget and finalization can add turns. Probe counts include only distinct evidence references that resolve to records. Endpoint counts come from the debrief or its linked probes. A pursued chain means a follow-up intent was linked. This does not establish that the work completed.
- **Tool coverage** counts deliveries per selection and invocations from completed tool events. The shell share uses all such events as its denominator. A request that never returned a result can still be visible in the turn inspector.

The final ARTEX team report checks fast-prune credit against the recorded turn count. It requires a concrete falsified claim, a positive count at most the larger of six or half the cap rounded down, and no termination by the cap. Declared early stops outside this bound are counted separately. Missing turn evidence earns no bonus. The live model-facing score is unchanged.

## Data and limits

The engine writes a cycle journal, revisioned ORIENT files, worker annotations on the transcript, compact events and an aggregate in the final report. A valid cycle journal is required. The API reports unavailable for older runs even if they have an ORIENT folder. It never reconstructs historical model output. Partial records are flagged and a live page refreshes every five seconds, with a three-second shared read cache.

Provider summaries are optional. The inspector only shows summaries explicitly returned by a provider, plus visible assistant replies and preambles. It does not request private thinking. Summaries are limited to 8,000 characters and replies to 16,384 characters. Secret-like fields, credential registration arguments and opaque command bodies are withheld. Planner tool results show receipt or refusal and the amount returned. The audit view omits shell and credential tool output. Text from files is displayed as inert text.

Treat the local run directory as sensitive even after redaction. Free-form prose can contain identifying details. Review it before sharing. The page makes no provider calls, changes no scope and never starts, resumes or steers a run.
