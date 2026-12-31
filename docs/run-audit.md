# Read-only run audit

Open **Pentests → run → Audit**. For a run with cognition enabled, the header and the graph's **Second planner** panel also link to the audit. The page has no run controls. The local API serves the same view at `GET /api/pentests/:id/runs/:runId/orient`.

## Live and Trace Inspector

Open **Pentests → run → Live** to follow the run. The starting point uses the run clock and the first available graph label. The current focus comes from recorded activity and the desired outcome comes from the first referenced ORIENT mandate. Missing goals stay empty. A request for review stays visible even while looking at an earlier event. **Review evidence** lists the current requests and links to the existing controls in Overview. Live cannot answer a request, change scope or send an instruction.

- The trace and graph share one read-only snapshot from `GET /api/pentests/:id/runs/:runId/live`. The browser polls three seconds after the previous read finishes while the run is active. Concurrent readers share a three-second server cache. A failed refresh keeps the last snapshot and displays a warning.
- Select an agent or search the recorded fields. A mark shows an event and a bar spans a recorded duration. **Pause view** holds a snapshot locally. **Replay 60s** plays the last minute of records at four times normal speed. Drag the cursor or use the arrow keys to inspect one instant. **Back to live** picks up the latest snapshot.
- Select an event to see its graph neighborhood. Select a node to locate a related record. Solid edges come from the graph journal. Dashed edges come from matching references. The compact graph shows up to four direct neighbors. Use the **Graph** tab for the wider view.
- Choose **Open full turn** or **Trace → Trace Inspector** to read the captured message, provider summary, structured calls and available results. Search the current view, copy a field or download the selected sanitized record as JSON. **View graph at…** returns to that instant. The existing Trace view remains available.
- Operator receipts and explicit references to operator facts are separate evidence. A later action alone cannot establish that an instruction was delivered, used or responsible for an outcome.

The ARTEX audit clock records UTC for new transcript events. Baseline keeps its existing format. Live retains undated events for inspection and omits them from timed replay. Old timestamps can have only second precision. The reader groups events that share a timestamp. Unknown result times stay out of historical frames. Elapsed testing time can exclude pauses and cannot establish a UTC timestamp.

## Reading the evidence

- **Run diagnostics** links each count to a filtered list. A decision with no accepted actions can have zero proposals, rejected proposals or missing records. Inspect the cycle before assigning a cause. Skipped ticks, invalid replies and errors are separate from decisions.
- **Planner cycles** joins the ledger to graph events by cycle ID. A tick without a graph node gets its own ID. Counts cover creations and actions on existing intents. The ranking shows only the entries present after the prompt budget was applied. The UI joins the extra evidence at read time so it stays out of the graph used by the agents.
- **ORIENT dossiers** compares adjacent saved revisions in numeric order. The diff ignores object key order and retains list order. A missing revision cannot be inferred from the surrounding revisions.
- **Worker depth** shows recorded turns per intent. Calls and results are matched by worker, turn and call ID. The cap is the assigned budget and finalization can add turns. Probe counts include only distinct evidence references that resolve to records. Endpoint counts come from the debrief or its linked probes. A pursued chain means a follow-up intent was linked. This does not establish that the work completed.
- **Tool coverage** counts deliveries per selection and invocations from completed tool events. The shell share uses all such events as its denominator. A request that never returned a result can still be visible in the turn inspector.

The final ARTEX team report checks fast-prune credit against the recorded turn count. It requires a concrete falsified claim, a positive count at most the larger of six or half the cap rounded down, and no termination by the cap. Declared early stops outside this bound are counted separately. Missing turn evidence earns no bonus. The live model-facing score is unchanged.

## Data and limits

The engine writes a cycle journal, revisioned ORIENT files, worker annotations on the transcript, compact events and an aggregate in the final report. The Audit tab requires a valid cycle journal. Live also works with the available transcript and graph events when a cycle journal is missing. It never reconstructs historical model output. Partial records are flagged. The Audit tab refreshes every five seconds during a run.

Provider summaries are optional. The inspector only shows summaries explicitly returned by a provider, plus visible assistant replies and preambles. It does not request private thinking. The inspector adds no text length limit to available sanitized messages, summaries or structured results. List titles are previews. Existing source cuts, missing logs and provider limits cannot be reversed. The run reader retains its 256 MiB limit per transcript or planner journal and 64 MiB for stored events. Secret-like fields, credential registration arguments and opaque command bodies are withheld. Planner tool results show receipt or refusal and the amount returned. The audit view omits shell and credential tool output. Text from files is displayed as inert text.

Treat the local run directory as sensitive even after redaction. Free-form prose can contain identifying details. Review it before sharing. The page makes no provider calls, changes no scope and never starts, resumes or steers a run.
