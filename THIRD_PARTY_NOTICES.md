# Third-party notices

The v2 application uses Bun, React, Vite, Base UI, Zod, and the `ignore` package. These projects and their dependencies retain their respective licenses; see their package distributions and the lockfile for the exact versions.

Standalone release builds embed the Bun runtime pinned in `.bun-version`. Its upstream license and linked-library notices are recorded in `licenses/BUN-LICENSE.md` and included in release archives. Update this file when updating the pinned runtime. Release archives also include the available license and notice files from installed dependencies, and the Inter font license.

Inter is distributed under the SIL Open Font License 1.1. Its complete license is included in `web/public/fonts/OFL.txt` and in the built dashboard.

Icon provenance for the app-supplied Nucleo assets is recorded in `web/src/components/nucleo-icons.manifest.json`. Third-party assets retain their applicable licenses.

Codex and Claude Code are separately installed applications invoked through their public CLIs. Their executables, credentials, and source code are not included in this repository.

Provider brand marks for OpenRouter, Together AI, Fireworks AI, Groq, DeepSeek, Mistral AI, xAI, and Cerebras in `web/src/components/provider-brand-marks.ts` are taken from `@lobehub/icons-static-svg` 1.107.0 (MIT License, Copyright (c) LobeHub). The marks are trademarks of their respective owners and identify those providers only.

The ARTEX-FULL study snapshot under `src/harnesses/pentest/engine/src/ph4/assets/decepticon/` is copied from a local Decepticon checkout at revision `eac0b420ad77a24aee897327e8690c284197a4f9`. Those files remain under the Apache License 2.0; the copy of that license is `src/harnesses/pentest/engine/src/ph4/assets/decepticon/LICENSE`. The sandbox web engine in that snapshot is adapted from insane-search (MIT); see `decepticon_sandbox/web/NOTICE.md` and `INSANE_SEARCH_LICENSE`. The snapshot is stored for later study work and is not loaded by the current worker.
