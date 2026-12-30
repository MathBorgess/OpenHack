# ARTEX-FULL Burst Cognition como AOF: estado atual de Recon, CKE e CTI (base bug bounty) e sessões de lacuna

> Documento de estudo. Descreve **o que o engine já faz** (com arquivo:linha), **o que falta**
> para virar uma AOF de altíssimo nível em bug bounty, e **sessões de lacuna** (sessões de
> "buraco" de cobertura) para guiar o próximo ciclo de desenvolvimento. Sem mudar salvaguardas:
> autorização, consentimento (`PentestConsentDialog`), `X-OpenHack-Engagement`, escopo,
> pacing, default não-destrutivo e o registro da run continuam como estão.

Referências de leitura no repo: `src/harnesses/pentest/engine/src/ph4/` e `src/core/kb.ts`.

---

## 0. Como o ARTEX-FULL Burst Cognition está montado (mapa de 1 minuto)

| Camada | Módulo | Papel |
|---|---|---|
| Blackboard | `graph.py` | Nós `asset/route/fact/hypothesis/chain/intent/finding/debrief/signal/...`; fonte única de verdade da run |
| Controle | `planner.py` (2733 linhas) | ORIENT + OODA: emite/steera intents, prioriza cadeias (hypothesis→validation_poc, finding→escalation), calibra prioridade por impacto e alinhamento ao objetivo |
| Execução paralela | `swarm.py` (1497) | 4 workers + chaining habilitado; claim por prioridade (`graph.claim`, `graph.py:757`) |
| Ferramentas | `tools.py` (4261, **74 tools**) | HTTP batch/diff/race, authz_matrix, js_analyze, jwt, graphql, tls, browser, ffuf, sqlmap, dalfox, nuclei, caido, ghidra, kb_*, osint_*, recon_enum, url_archive, param_mine, secret_scan, fuzz_path, bypass_403, ... |
| Recon determinístico | `recon.py` + `assets/recon_probe.py`, `katana_crawl.py`, `js_chunk_graph.py` | Katana crawl → robots/sitemaps/API descriptions → wordlists → verify; inventário em `routes.md` |
| Conhecimento (CKE) | `kb.py` (3622) + `src/core/kb.ts` | SQLite `kb.db` (FTS5 BM25 + conceitual) com CWE/CAPEC/ATT&CK/WSTG/KEV/OSV/GHSA/NotHoly CKE/business_logic |
| OSINT/CTI | `osint.py` (626), `temporal_diff.py`, `amass_sidecar.py`, `wayback` | Lookups passivos mediados (só com aprovação) e diffs temporais |
| Metacognição | `metacognition.py` (380) | Sensores determinísticos (repeated_same_route, shallow_switching, stagnation, gate_constant, fail_loop, turn_cap_burn, scanner_underuse, optimism_inflation…) — consultivos |
| Evidência | `traffic.py`, `probes.jsonl`, `proxy-log.jsonl` | Toda troca HTTP vira `probe:NNNN`; validação + PoC (`poc.py`) exigem control run |
| Papéis LLM | `roles.py`, `prompts.py`, `study.py`, `soundwave.py`, `specialists.py` | goal/auto/planner/worker/validator/poc/soundwave/finding_verifier etc. |
| Gate de exploração | `batch_gate.py`, `recon_gate.py`, `hitl.py` | Batch approval, recon gate, steer/kill/resume/message/gate_suggest/provide_session/update_invariant |
| Estudo | `experiment.py`, `team_score.py`, `cvss4.py`, `severity.py` | Preset `artex_full`, cognition on, CTF cooperativo (CVSS 4.0²), floor de severidade |

O "Burst" é o **chaining**: cada worker fecha um intent e o planner devolve chains
(`chain:verify-hyp:*`, `chain:escalate-*`, `chain:debrief:*`) com prioridade — e, desde esta
mudança, um intent de **finish PoC** (`escalation_stage="verify_poc"`) vale **prioridade 10**
(`planner.py` `prioritize_hypothesis_chains`, `create_intent`, `apply_model_decision`).

---

## 1. Recon — estado atual

### 1.1 O que já existe (forte)

- **Mapeamento mecânico antes de qualquer modelo**: `recon.py` roda Katana crawl, lê
  robots/sitemaps/OpenAPI, tenta wordlists sob cada diretório visto e verifica rotas
  (`run_recon`, `recon.py:42`). Inventário determinístico em `/work/engagement/routes.md`
  (a run da Tinder mapeou **1984 rotas** no total, segundo log do p6).
- **Recon passivo externo** (`recon_enum`, `tools.py:282`): Amass passive/sources, subfinder,
  Certificate Transparency (`crt.sh`) e resolução `dnsx` (`amass_sidecar.py`). Host fora de
  escopo é **lead**: precisa de `propose_allowlist_host` + consentimento antes de tocar
  (`osint.py` e `hitl.py`).
- **URL histórica** (`url_archive`): gauche/wayback CDX via mediador OSINT read-only
  (`tools.py:305`, `osint.py:1951`), e `temporal_diff.py` produz diff passado-vs-presente
  (`added_routes`, `changed_routes`, `historical_routes`, bundles JS diffados) — ex.:
  `temporal_diff.json` da run registrou `historical_routes: 8`.
- **Superfície JS**: `js_analyze` + `js_chunk_graph.py` → `js-intel.md`, `js-routes.json`,
  `js-graph.json`; `secret_scan`, `param_mine` (parâmetros ocultos), `crawl_urls`, `asset_track`.
- **Fingerprint de stack** alimenta o KB (`detected_fingerprints` → OSV/KEV) e gatilha
  escalada (ex.: Next.js → `_next/data`, Spring → actuator, PHP → `.bak/.swp/.git`).
- **Dois eixos de recon que hoje definem a qualidade**:
  - **Eixo A — superfície**: rotas, hosts, parâmetros, JS, históricos;
  - **Eixo B — identidade/estado**: `identity_diff`, `authz_matrix`, `session_request`/
    `provide_session` (sessão customer), `oob_allocate`/`oob_poll`, `proxy-log.jsonl`.
- **Caido**: `caido_history`/`caido_replay` (sidecar) para importar tráfego do operador (ex.:
  Burp export) e enriquecer a matriz de rotas.
- **Scanners**: `nuclei_scan`, `dalfox_xss`, `sqli_scan` (sqlmap `--batch`), `fuzz_path`,
  `bypass_403`, `ingest_scan_leads` → leads viram nós do grafo, nunca "finding" até replay.

### 1.2 Lacunas do recon (bug bounty)

1. **Superfície de host/porta e subdomínio é reativa**: o `recon_enum` só roda se o worker
   chamar; não há um passe de descoberta passiva obrigatório no round-0 para o `scope`
   raiz (CT + subfinder + wayback + ASN/PTR). Em bug bounty isso é o que mais paga.
2. **Sem CTI de terceiros/ativos**: não há lookup passivo de DNS histórico/permutation
   (dnsgen), ASN (rdap/arin), de serviços (shodan/censys/fofa), nem de vazamentos de
   credencial/JS de terceiros.
3. **Sem crawl de parâmetros normalizado**: `param_mine`/`fuzz_path` existem, mas não
   existe um `param_fingerprint` (cada parâmetro visto em GET/POST/JSON vira inventário com
   papel — filtro, ID, ordenação, preço, tenant).
4. **Autorização de recon limitada**: só `crt.sh`, `rdap.org` e `wayback` são exemplos
   mediados; não há catálogo de providers pre-aprováveis pelo operador (com modelo de custo).
5. **Temporal diff é passivo/estático** (Wayback exportado); não há "delta de bundle JS"
   contínuo entre passadas (hash de chunks, endpoints removidos/adicionados por diff real).
6. **Sem mapa de "rotas adjacentes"** derivadas do JS (ex.: `api.gotinder.com/v2/*` quando o
   bundle cita `/v3/*`): o `route_catalog.py` existe (catalogam rotas por família) mas não é
   explorado como alavanca de adivinhação guiada.
7. **Recon de subdomínio não mede "vizinhos"**: hosts irmãos descobertos em JS ficam como
   `asset` soltos — falta fila `host → auth-scope` e "same-org" inference.

---

## 2. CKE — estado atual (o que o motor de conhecimento dá hoje)

`kb.db` (~12,9 MB) carregado em `~/.openhack/kb.db`:

| Fonte | Entradas | Uso |
|---|---:|---|
| `cisa_kev` | 1500 | explorado em produção (KEV) |
| `cwe` | 956 | taxonomia |
| `attack` | 706 | ATT&CK Enterprise |
| `capec` | 559 | padrões de ataque |
| `osv` | 248 | advisories de pacote (versão afetada) |
| `notholy_cke` | 180 | write-ups/payloads/procedimentos curados |
| `ghsa` | 136 | advisories GitHub |
| `wstg` | 133 | testes OWASP |
| `business_logic` | 10 | invariantes embutidas |

Relações (`kb_relations`): 1833 `has_weakness`, 1212 `enables_attack_pattern`,
296 `references_cve`, 271 `maps_to_attack`, 46 `tested_by_wstg` — a cadeia
**CVE→CWE→CAPEC→ATT&CK** é a espinha do escalonamento.

### 2.1 Capacidades atuais do CKE no run

- **4 tools de KB** (estágio Busca/Pivota/Confere/Cita):
  - `kb_search` — BM25 + conceitual + ID exato, com `entity` (`cve/cwe/capec/attack/wstg/
    advisory/invariant/guide`), `version`, `sort` (`risk/newest/severity/relevance`);
  - `kb_read` — corpo completo da entrada;
  - `kb_related` — pivô CVE→CWE→CAPEC→ATT&CK (a estrela do escalonamento);
  - `kb_vuln` — `lookup` (cartão CVE/GHSA), `advisories` (OSV/GHSA por pacote/ecossistema/
    versão), `search` (filtro por CVSS/KEV).
- **Ranking composto** no `kb.py` (30 fingerprint + 25 versão + 20 recência + 15 superfície
  + 10 severidade/exploitabilidade) e **dedupe canônico de CVE**; `version_status`
  (`affected`/`likely_fixed`) filtra fixos (patch `kb.py` desta revisão).
- **Brief injetado por contexto**: `kb-brief.md` na run traz fingerprints, entry points
  (`auth_oauth_jwt`, `object_bola_idor`, `file_upload_media`, `graphql_api`,
  `ssrf_webhook_redirect`), pivôs e refs de chaining — ex. na Tinder: 12 refs curadas.
- **Escalation chain** anexa a finding/hypothesis (`kb_escalation_chain`,
  `kb_next_actions`, `kb_pivot_path`) → vira nó `chain:escalate-*` e, via planner, intent.
- **Ledger de citações** (`kb_ledger`): argumentação deve citar `[Source · ID]`.
- **Filtro de ruído** de KB (anti-alias: `express` ≠ `expression`, `nginx` ≠ `nginx-ui`).
- **OSV/KEV sincronizados fora do run** (`src/core/kb.ts`, `syncKb`; `notholy_cke` por MCP
  NotHoly; GHSA e OSV hidratados com `published_at`, `affected_versions` e EPSS FIRST).

### 2.2 Lacunas do CKE para bug bounty

1. **CKE é majoritariamente "vuln class" e "vuln package"** — não é **CTI**: não há
   **campanha/técnica/threat actor** ligados ao alvo (ex.: Tinder recebe `React2Shell`,
   `Next.js middleware`, `Spring4Shell`? O KB tem CVE, mas não há "exploit availability",
   PoC público, data de disclosure KEV+EPSS combinadas num score de exploração).
2. **Sem "exploit provenance"**: `references_json` existe, mas não há link curado para
   PoC público (GitHub/Exploit-DB), nem confiança/idade do PoC; `kb_vuln` não ranqueia por
   "exploit maduro".
3. **Sem "checklist por tecnologia" acoplado ao stack detectado**: WSTG tem 133 testes, mas
   não há `kb_techchecks` (ex.: "Next.js → header `Next-Router-Prefetch`" / "Spring →
   actuator" / "Node → prototype pollution") que dispare intent automático por fingerprint.
4. **Sem "writeup retrieval" de bug bounty** (HackerOne/Bugcrowd disclosures por classe,
   acceptance rate, valor). A base tem `notholy_cke` (180) mas não um repositório curado
   com **padrões aceitos** e **triagem** ("o que o triager rejeita").
5. **Sem contaminação negativa**: `learnings.json` guarda hipóteses falsificadas, mas o KB
   não tem uma "anti-finding" list ("class X on route family Y was already refused for
   reason Z") que o planner converse com o ranking (o planner hoje só evita duplicata por
   similaridade, não por "já refutado neste alvo").
6. **Sem "recon-to-KB" automático**: o recon descobre `next`/`spring` no bloqueio de JS, mas
   o `kb_search` só é chamado pelos papéis (LLM); não há trigger determinístico
   "fingerprint novo → kb_vuln(version) → fact:kb:fingerprints → intent" (hoje existe um,
   `fact:kb:fingerprints`, mas é só um fato de contexto, não uma fila).
7. **Sem "bounty-specific" no KB**: valor/duplicidade (pelo alvo), escopo program (ex.:
   "out of scope: go.tinder.com"), e regras do programa são texto livre em
   `engagement.rules.notes`, não estruturado (fence de allow/deny para o planner).

---

## 3. CTI — estado atual (e onde dói)

O que existe hoje é **CTI passiva no sentido "IOC de vulnerability"**:

- `epss`/`epss_date` (FIRST) e `kev` (CISA) em `kb.db`, coluna `kev` (1550 linhas marcadas!)
  e `epss` em 489 linhas; `published_at` em 308 (a hidratação OSV/GHSA desta revisão).
- `temporal_diff.py` (Wayback CDX + JS snapshots) e `wayback-snapshots.json` (o host
  fornece `p:/in/wayback-snapshots.json`).
- `osint.py` (626) mediador fail-closed: GET read-only, TLS estrito, sem credenciais,
  sem `X-OpenHack-Engagement`, allowlist aprovada por host; log `osint-log.jsonl`.
- `recon_enum` (amass/subfinder/crt.sh/dnsx) e `asset_track`.
- `osint-log.jsonl` + `allowlist_approvals` no `report.json`.
- `team_score.py` (CVSS 4.0²) e `metacognition.py` como métricas de "inteligência" da run.

### 3.1 Lacunas do CTI

1. **Sem fontes CTI estruturadas**: não há "threat intel" em sentido estrito — CISA KEV é
   a única "threat feed", e não há correlacionar CVE↔KEV↔EPSS↔exploit real (ex.: "EPSS
   .91, KEV, PoC público publicado ha 3 dias, técnica CAPEC ativa").
2. **Sem "tiro de longo alcance" no escopo**: nenhuma checagem de
   **dangling DNS / takeover**, **subdomain entropy**, **certificate transparency diff**
   ou **staging/legacy host** por proveniência (ex.: `*.staging`, `*.tools`,
   `*.webstaging` já aparecem no escopo Tinder, mas não há `takeover` tool).
3. **Sem dedupe por "public disclosure"**: o CTI não avisa "esta rota já teve relatório
   público" (não há lookup de disclosures/HackerOne).
4. **Sem contaminação de temporalidade**: `temporal_diff` é uma foto, não um "monitor"
   (não há comparação entre run N e run N-1; `learnings.json` acumula, mas não há
   `asset_diff` assinado por hash de chunk JS).
5. **Sem "threat model" por família de negócio**: dating/app social tem ameaças
   específicas (match forcing, localização precisa, hide_age); o KB `business_logic` é
   pequeno (10 invariantes), e não há "threat model" declarado.

---

## 4. Sessões de lacuna (o que fazer para ser AOF de altíssimo nível)

Cada sessão abaixo é uma frente de estudo/desenvolvimento com objetivo, evidência de entrada
e critério de saída. São "sessões de lacuna", não features.

### S1 — Recon passivo obrigatório no round-0 (scope-wide)
- **Objetivo**: todo engagement tem, antes de qualquer worker, um `recon_enum` + CT + subfinder
  + wayback + (opcional) ASN/PTR, com hosts fora de escopo virando `propose_allowlist_host`.
- **Lacuna**: hoje depende de um worker decidir.
- **Critério**: `routes.md` do round-0 contém `hosts` com fonte (CT/subfinder/wayback) e
  `proposal` pendente de consentimento.

### S2 — "Stack → tech check" automático (CKE→intent) *(parcialmente implementado)*
- **Objetivo**: `detected_fingerprints` dispara `kb_vuln(package, version)` + WSTG por tech
  e emite intent `intent:techcheck-<tech>` (prioridade 9/10), sem esperar o planner chamar
  `kb_vuln`.
- **Feito nesta revisão**: isolados sinais especulativos (`objective:*`, `constraint:*`,
  `capability:invariant:*`, `fact:kb:*`) de `extract_kb_signals` (`kb.py`) e de
  `infer_application_domains` (`domain_logic.py`), separando `auth_session_login` de
  `auth_oauth_jwt` e exigindo `required_signals`/`strong_keywords` reais para evitar
  fingerprints/invariantes fantasma (`oauth`/`oidc`/`mfa`/`dating_social`).
- **Próximo**: trigger determinístico `fingerprint confirmado → intent:techcheck-*`.

### S3 — CTI "exploit maturity" no KB (KEV+EPSS+PoC público+CAPEC)
- **Objetivo**: um campo `exploit_maturity` (0–3) e `threat_score` no `kb.py` (KEV=1,
  EPSS≥0.7, PoC/reference, CAPEC aplicável) ordenando o ranking de `kb_vuln`.
- **Critério**: CVE com KEV+EPSS alto sobe acima de CVE "novo e sem exploit".

### S4 — Recon de "vizinhos" (hosts e rotas irmãs)
- **Objetivo**: hosts e famílias de rota descobertos em JS/wayback viram `asset` + fila
  `host → auth-scope` e permits a detecção de BOLA/BFLA em estágio/staging.
- **Critério**: `temporal_diff` lista `historical_routes` e `changed_js_chunks` como
  `asset:route` com `first_seen`/`last_seen`.

### S5 — AntiFinding / negative knowledge no planner *(implementado no Planner/ORIENT/Workers)*
- **Objetivo**: hipóteses falsificadas e "hardening" entram num `anti`-índice que o planner
  consulta para não re-emitir a mesma classe na mesma família de rota.
- **Feito nesta revisão**: `_negative_knowledge_index` e `_matches_falsified_knowledge` em
  `planner.py` bloqueiam reabertura de intents/hipóteses equivalentes a `hypothesis`
  `falsified` ou `debrief.falsified_claims` sem novo delta de rota/versão (`/v1/` vs `/v2/`)
  ou `reopen_reason`, e `falsified_paths` passou a ser exposto em `orient_dossier.py` e no
  contexto inicial dos workers (`swarm.py`).
- **Próximo**: estender filtro `exclude_falsified=true` diretamente nas buscas de `kb_search`.

### S6 — Param inventory e "surface diff" *(parcialmente implementado)*
- **Objetivo**: cada parâmetro visto em tráfego/JS (GET, POST, JSON) vira nó estruturado
  no grafo; `diff` entre passadas mostra parâmetros novos (risco de mass-assignment).
- **Feito nesta revisão**: `param_mine` (`tools.py`) persiste parâmetros descobertos tanto
  no nó da rota quanto em nós `fact:param:<slug>` (`param_inventory=True`), e `swarm.py`
  injeta o bloco `DISCOVERED PARAMETERS` no contexto inicial dos workers.
- **Próximo**: diff de parâmetros entre passadas e emissão automática de `intent:param-fuzz`.

### S7 — CTI de takeover e "dangling"
- **Objetivo**: passivo `cname/dangling/takeover` (CNAME para provider morto, bucket S3,
  CloudFront, Azure, Heroku) como tool `takeover_check` (não destrutiva, GET de prova).
- **Critério**: resulta `finding` com CVSS 4.0 e PoC `control` (CNAME correto vs dangling).

### S8 — CTI de "public disclosures" e duplicidade
- **Objetivo**: `kb`/`osint` pode consultar (aprovado) um índice de disclosures por
  domínio/classe (HackerOne/Bugcrowd JSON) para marcar `likely_duplicate` no finding.
- **Critério**: finding traz `dupe_risk: low|medium|high` e citação.

### S9 — "Threat model" declarado no engagement
- **Objetivo**: o operador dá `threat_model` (ex.: "dating social, PII, ATO, location")
  e o planner mapeia para CAPEC/ATT&CK (CWE→CAPEC) e prioriza as famílias.
- **Critério**: `planner` mencione `threat_model` e priorize ao menos 1 família.

### S10 — "Burst" de PoC: prioridade máxima para finish PoC *(endurecido com gate empírico)*
- **Feito nesta revisão**: intents com `escalation_stage="verify_poc"` (finish PoC)
  mantêm prioridade **10** (`planner.py`: `prioritize_hypothesis_chains`, `create_intent`,
  `apply_model_decision`) **apenas quando há evidência empírica real** (`probe:NNNN`, fato
  de worker, rota confirmada); hipóteses especulativas baseadas apenas em invariante/fingerprint
  ou protocolos ausentes das rotas mapeadas ficam limitadas a P6/P7 (`primitive_probe`).
  Além disso, `chain:debrief:*` agora propaga `prerequisites` (`observed_deltas`) e
  `evidence_ids`, `toolrag.py` entrega `graph_register_credential` em `_LEAN_BOOKKEEPING` e
  `jwt_analyze`/`jwt_inspect` em `finding_verifier`, `swarm.py` injeta credenciais redigidas
  do grafo, `browser_journey.py` possui fallback auditável fail-closed do Caido para o proxy
  marcado (`HTTPS_PROXY`), e `loop.py`/`tools.py` adicionaram hints cirúrgicos sem spam e
  aviso de early-stop após 4+ respostas `404` consecutivas sem resposta viva.
- **Próximo**: ligar `metacognition` a "PoC in flight" (ex.: `turn_cap_burn` antes do PoC
  vira signal e não mata o intent).

---

## 5. Riscos/observações de offsec que costumam matar a qualidade

- **429 CloudFront**: a run Tinder bateu `exhausted` (20 → 2,5 rps) e perdeu cobertura
  (`partial_verification`). Um `rate_policy` por origem + `Retry-After` + `jitter` e um
  "fallback a 1 rps" no PoC resolveriam (o PoC control rodou em 400 = custo baixo).
- **Sessão ambígua**: `OPENHACK_NO_SESSION_AUTH=1` + `CURL_HOME` no `unauth` é frágil para
  Python (`usercustomize` ausente) — o PoC precisa ler `scan-headers` ou env explícita.
- **Pool de workers**: com 4 workers e chaining, um intent "finish PoC" (P10) sem
  `lease_until` coerente pode ser roubado por expiração (`graph._expire`). O
  `renew_claims` cobre, mas precisa ser chamado ao estender tempo.
- **Evidência**: `independent_review_verdict` rejeitou a ED Tinder por
  `body_excerpt` vazio nos probes (razão `needs_evidence`). Garantir `body_excerpt` nos
  probes que a validação usará evita "finding real, rejeitada".
- **Sensores consultivos**: `metacognition` sinaliza `gate_constant`, `fabricated_evidence`
  etc.; já virou signal no grafo. Evitar que um signal "fabricado" cancele um PoC em
  andamento.
- **`cvss4` + floor**: o `severity.py` aplica piso por CWE; para CWE-359 a ED ficou em
  `medium` (5.7) — se o triager vir PII exata, `high` é defensável. Explicitar no
  `finding` o `severity_note` quando o piso não foi aplicado.

---

## 6. Métricas para medir "AOF de altíssimo nível"

| Métrica | Onde olhar | Meta qualitativa |
|---|---|---|
| Cobertura de superfície | `routes.md`, `coverage_read` | famílias por classe de teste testadas vs mapeadas |
| Densidade de evidência | `probes.jsonl` com `body_excerpt` | ≥ 1 replay por finding confirmado |
| Taxa de prova | `report.json` `findings[].poc.status=proven` | ≥ 80% provado com control |
| Duplicidade | `dupe_risk` (S8) | ≤ 1 finding repetido por classe |
| Falso-positivo | `rejected` / `unproven` | ≤ 10% dos candidates |
| Exploitability | `cvss4` + KEV/EPSS (S3) | priorização por "exploit maduro" |

---

## 7. Perguntas-guia para o próximo estudo (offsec)

1. Quais classes de bug (CWE) o engine **não** cobre com tool dedicada (takeover, cache
   poisoning, request smuggling, HTTP/2 desync, prototype pollution, race, idempotência)?
2. O KB já contém PoC público por CVE? Se não, qual é o custo de curador `exploit` (S3)?
3. O planner consegue "deduplicar por história" (alvo já reportou X)? (S8/S5)
4. Como transformar `js-intel` em uma **fila de endpoints com versionamento** (S2/S4)?
5. Qual é o maior buraco de CTI que dá retorno **em bug bounty** (takeover + subdomain
   + WAF/origin)?
6. Como fechar o loop "recon → KB → intent → PoC → finding → novo recon"? (feedbacks
   `learnings.json` e `anti` knowledge)

---

### Anexo A — arquivos-chave referenciados

- `src/harnesses/pentest/engine/src/ph4/recon.py`, `assets/recon_probe.py`, `katana_crawl.py`, `js_chunk_graph.py`
- `src/harnesses/pentest/engine/src/ph4/kb.py`, `src/core/kb.ts`
- `src/harnesses/pentest/engine/src/ph4/osint.py`, `temporal_diff.py`, `amass_sidecar.py`
- `src/harnesses/pentest/engine/src/ph4/planner.py`, `swarm.py`, `tools.py`, `escalation.py`
- `src/harnesses/pentest/engine/src/ph4/metacognition.py`, `orient_dossier.py`, `study.py`
- `src/harnesses/pentest/engine/src/ph4/assets/artex/knowledge/data/{attack,capec,cwe,wstg}.json`
