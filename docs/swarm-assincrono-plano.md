# Swarm assíncrono + metodologia PASTA (ARTEX-FULL): plano revisado

> Revisão de 2026-12-31 do plano "Swarm Assíncrono Zero-Bubble", conferida contra o código da
> branch `feat/read-only-run-audit` (`f01e1c7`) e alinhada à metodologia **PASTA** (7 estágios)
> e a `docs/pentest-auditavel-plano.md`.
> Vale só para `artex_full` com `cognition: true` na execução; a aba `Plan` (somente leitura)
> funciona nos dois presets. O **Baseline continua byte-idêntico**.
> Os números são agregados, sem alvo nem conteúdo de run.

## 1. O que muda em relação ao plano original

| Plano original | O que o código e as runs mostram | Decisão |
|---|---|---|
| Eliminar a espera entre tarefas | A troca de tarefa já leva 0 a 0,6 s (mediana). O tempo se perde na abertura e no fim | Mudar o alvo: abertura e cauda |
| Cortar ≥50% dos tokens do Planner | O Planner usa 3–10% da entrada nas runs com workers; cortar metade economiza cerca de 1,5–5% | Vem por último, e começa pelos workers |
| `event_id = version` | `version` só sobe com `wake=True`, mas `replay()` sobe a cada operação: o número muda depois de um Resume | Criar um `seq` próprio, gravado no journal |
| Remover o Round-0 síncrono | Com fila vazia e ninguém ocupado, os workers encerram antes da primeira tarefa | Primeiro corrigir a condição de saída |
| `dedup_key` por hash | O matcher atual já compara rotas, CWE, autenticação e texto aproximado. O hash cobre menos, e intents sem rota colidiriam | Hash só como atalho antes do matcher |
| Fórmula com HITL em B=100 | Evidência e endosso somam até 90: uma tarefa comum chega a 120–140 e passa o operador | O operador vira uma camada acima da fórmula |
| Decaimento por rodada do Planner | A frequência das rodadas varia; o mesmo sinal decairia em ritmos diferentes | Decair por tempo ativo da run |
| Reabrir com qualquer `parent_ref` novo | Todo debrief tem id novo: reabriria sem fim | Só com mudança concreta, e com limite (≤ 2×) |
| Interface na fase 4 | Tasks, Live e Trace já leem os estados; um estado desconhecido sumiria da tela | Cada fase entrega a sua interface |
| "Sem colisão com a Audit" | A Audit, Tasks, Live e Plan já estão nesta branch | Estender as telas atuais |
| Prioridade puramente estrutural (Fase 3) | `compare_ranking.py` (`51375f0`) mostrou que a pontuação linear sozinha não melhora a ordem nos journals locais | Integrar sinais objetivos PASTA (Estágios 1, 4 e 6) e validar offline antes de ativar |

## 2. Medições e estado atual (`f01e1c7`)

Runs locais com cognição. Servem de referência, não de benchmark: alvos, modelos e durações variam.

- **Abertura:** 16–92 s até a primeira tarefa nas partes normais; cerca de 0,1 s nas partes por lote.
- **Meio:** espera acima de 5 s é minoria das trocas. Na parte com 16 workers, somou menos de 1% do tempo.
- **Cauda:** em uma parte com 8 workers, 15.676 s de 24.572 s (64%) ficaram com workers que não pegaram mais nada.
- **Silêncios longos** (até 16 h): todos os que passam de 10 min terminam no evento de início do processo.
  São intervalos entre parar e retomar, não espera do swarm. As métricas precisam descontá-los.
- **Recusas:** "duplicate of intent" aparece repetidamente. Hoje a proposta é descartada junto com a evidência que trazia.

**Já entregue nesta branch:**
- **Fase 0 (`5580445`):** `IdleMeter` em tempo ativo, recusas por motivo, tokens por papel e comandos HITL fora do lock do Planner.
- **Fase 1 (`71b9bc2`, `2e0e296`, `2aaa685`):** abertura sem esperar o Planner, saída única, `seq` monotônico, teto da fila e estado `superseded` para tarefas `open`.
- **Comparador offline (`51375f0`):** `engine/scripts/compare_ranking.py` (sem ativação da pontuação linear).
- **Trilha A + B2 de `docs/pentest-auditavel-plano.md` (`1d789ce`..`f01e1c7`):** catálogo STRIDE/WSTG/Top 10 2025, aba `Plan`, fluxo de dados com 7 fronteiras, exportação/prévia Markdown e conta declarada por probe.

## 3. Regras fixas e decisões fechadas (2026-12-31)

- Escopo, pacing, marcador `X-OpenHack-Engagement`, OAST local, modo não destrutivo, autorização e registro não mudam.
- Steer, kill, review, retest, retomada (inclusive novo ramo a partir de um nó) e allowlist continuam passando exclusivamente pelo `PentestConsentDialog`.
- **Sem pausas automáticas novas:** sensores aconselham; não adicionar pausa por família (mantém `AGENTS.md`).
- **Sem tags opcionais de conformidade por enquanto:** PASTA 1 extrai objetivos de negócio, requisitos de segurança e menções regulatórias (`LGPD`, `GDPR`, `PCI DSS`, etc.) somente das notas existentes (`rules.notes`) e verticais inferidas (`domain_logic.py`). Sem menção declarada = `"Não registrado"`.
- **Sem correlação SAST:** `src/harnesses/code-scanning/` permanece isolado; PASTA 5 correlaciona DAST, CVEs de versões observadas, hipóteses e achados de pentest.
- **Honestidade epistemológica:** toda afirmação declara sua base (`Declarado`, `Observado`, `Inferido`, `Desconhecido`); ausência de registro nunca vira zero, "ok" ou "risco zero".
- **Baseline byte-idêntico:** cada PR prova prompts, ferramentas e journal idênticos sem regenerar golden.
- **Runs pagas de comparação:** liberadas pelo operador sem limite rígido de orçamento para validação antes/depois (testes automatizados continuam 100% offline, sem API paga nem container).
- **Retomar de um nó como novo ramo:** incluído no roadmap (Fase 4), preservando o histórico imutável sob `PentestConsentDialog`.

## 4. Encaixe dos 7 estágios PASTA

| Estágio PASTA | Base existente (`f01e1c7`) | Evolução neste plano |
|---|---|---|
| **1. Definição de objetivos** *(negócio, segurança, conformidade)* | `rules.notes`, `focus-area:*`, `domain_logic.py`, `score_objective_alignment()` | Fase 3: estruturar metas/requisitos/conformidade **declarados nas notas** (sem tags opcionais no formulário) |
| **2. Definição do escopo técnico** *(infra, APIs, dependências, dados, superfície)* | `engagement.public.json`, `routes.md`, `js-graph.json`, `detected_fingerprints`, `recon_unavailable` | Fase 3: consolidar inventário técnico observado (hosts, APIs, versões, classes de dados) no `Plan` e no engine |
| **3. Decomposição da aplicação** *(fluxos, fronteiras, papéis, entradas)* | **Entregue (A3/A4/B2):** `FlowDiagram`, 7 fronteiras, papéis via `run-identity.ts`, `authz_matrix` | Entrada direta dos Estágios 4 e 6, sem duplicar taxonomia |
| **4. Análise de ameaças** *(threat intel, alertas, perfis de atacante)* | `threat_catalogue.json`, `kb.db` (KEV/EPSS/GHSA/OSV), `metacognition.py` | Fase 3: motor consultivo gera cenários plausíveis com perfil de atacante + KEV/EPSS (`threat_model`, teto 24) |
| **5. Análise de vulnerabilidades e fraquezas** *(DAST, CVEs/CWEs, achados → ativos)* | `kb_vuln`, `nuclei`/`dalfox`/`sqli_scan`, `threat_catalogue` (bug `B1` em CWE→WSTG) | Fase 3: corrigir `B1` e ligar DAST + CVEs de versão observada + hipóteses ao par **(ativo, cenário)** — sem SAST |
| **6. Modelagem e simulação de ataques** *(attack trees + validação real, ATT&CK/CAPEC)* | Cadeias da Fase 2 (`task_enqueue`, fusão, `chain:*`), `kb_related` (CWE→CAPEC→ATT&CK), `validate.py`/`poc.py` | Fase 4: Attack Trees observadas/simuladas, CAPEC/ATT&CK, prioridade em camadas validada offline e novo ramo a partir de nó |
| **7. Análise de risco e impacto** *(negócio, correções, risco residual)* | `cvss4.py`, `report.py`, `PlanPage.tsx` | Fase 6: impacto de negócio, fila priorizada de correções, reteste honesto (`D1`/`D2`/`D3`) e seção **Risco Residual** |

## 5. Fases

Cada fase é um PR separado, com a própria interface e um critério para seguir.

**Situação em 2026-12-31:** as fases 2 a 6 estão no código, com as exceções anotadas em cada uma e em
[pasta-fora-da-entrega.md](pasta-fora-da-entrega.md). Foram verificadas só com testes offline e o modelo falso. **Nenhum critério
"Seguir se" que depende de runs reais foi medido**, e eles continuam em aberto.

### Fase 0 — Medir e desbloquear o operador *(entregue em `5580445`)*
Medição de `worker_idle_start`/`worker_idle_end` em tempo ativo, recusas por motivo, tokens por papel e aplicação de `hitl-commands.jsonl` fora do `_lock` do Planner.

### Fase 1 — Abertura e saída *(entregue em `71b9bc2`, `2e0e296`, `2aaa685`)*
Saída única sem encerramento precoce, abertura assíncrona com `seed_dag`, teto `max_open`, `seq` monotônico e estado `superseded` para tarefas `open`.

### Fase 2 — Juntar em vez de recusar *(código entregue; critério não medido)*
**Entregue:** fusão com evidência e origem, entrega pelo `news()`, reabertura só por mudança registrada (≤ 2×) e `task_enqueue` com os limites do item 4.
**Falta:** medir a queda das recusas por duplicata em runs reais.

1. Trocar a recusa por fusão: a tarefa existente recebe a nova evidência e a origem. Hash exato como atalho, depois `_find_duplicate_intent`.
2. A fusão nunca altera o foco de uma tarefa `claimed`: a evidência chega pelo mesmo canal de `news()` usado pelas reviews.
3. Reabrir conhecimento negativo só com credencial nova, outro nível de ator ou probe com resultado diferente; no máximo 2 vezes por chave.
4. Ferramenta `task_enqueue` para workers: profundidade ≤ 3, até 2 filhas por tarefa, sujeita ao `max_open`, ao dedup e ao escopo. Exige evidência.

**Testes:** duas propostas iguais viram uma tarefa com duas evidências; debrief novo sozinho não reabre; o limite de filhas resiste a chamadas paralelas.
**Seguir se:** recusas por duplicata caem pelo menos 80% sem aumento de tarefas repetidas.

### Fase 3 — Base PASTA no modelo e no Planner consultivo (Estágios 1, 2, 4 e 5) *(código entregue; critério não medido)*
**Entregue:** eventos `pasta_scope` e `threat_model`, até 6 lacunas para o Planner, `threat_ids` separado de `cites`, `B1` e a interface.
**Falta:** usar a recência da `kb.db` (só KEV e EPSS contam hoje) e medir tokens do Planner e achados em runs reais.

*(Incorpora `B1` e evolui `B3` sem correlação SAST e sem campos novos no formulário.)*

1. **PASTA 1 (Objetivos):** derivar `business_goals`, `security_requirements` e `compliance_frameworks` apenas das notas existentes (`rules.notes`, `focus-area:*`, `ctf`) e verticais inferidas (`domain_logic.py`). Sem menção declarada = `"Não registrado"`.
2. **PASTA 2 (Escopo técnico):** consolidar no `Plan` (`run-plan.ts`) e no estado do engine o inventário técnico observado: hosts, APIs, componentes/versões observados (`detected_fingerprints`) e classes de dados sensíveis (`entities.json`), ao lado das lacunas `recon_unavailable`.
3. **PASTA 4 (Análise de ameaças plausíveis):** no engine (determinístico, sem chamada extra ao modelo), cruzar decomposição (PASTA 3: fronteira + papel), `threat_catalogue.json` (STRIDE), threat intel local (`kb.db`: KEV, EPSS, recência) e alertas (`metacognition`) para emitir eventos `threat_model` (teto 24 cenários ativos) com perfil de atacante explícito.
   - O Planner recebe até 6 lacunas dentro do orçamento atual e cita IDs em `threat_ids` (separado de `cites` **antes** de qualquer calibração de prioridade). Tarefa sem ameaça segue válida como **emergente**.
4. **PASTA 5 (Vulnerabilidades e fraquezas ligadas a ativos — sem SAST):** corrigir a tabela `CWE → WSTG` (`B1`) em Python e TypeScript; vincular leads DAST (`nuclei`/`dalfox`/`sqli_scan`), CVEs de versão observada (`kb_vuln`) e hipóteses CWE ao par **(ativo, cenário PASTA 4)** como `Indício`/candidata — nunca como `Confirmada` antes da simulação/prova.
5. **Interface:** `PlanPage.tsx` e `PlanThreats.tsx` exibem objetivos/conformidade (PASTA 1), inventário técnico (PASTA 2), perfil de atacante + KEV/EPSS (PASTA 4) e fraquezas DAST/CVE ligadas (PASTA 5).

**Testes:** nenhum CWE/WSTG solto; citar `threat_ids` não eleva prioridade; conformidade não declarada fica `"Não registrado"`; lead DAST/CVE ou resposta do alvo nunca confirma nem exclui ameaça; Baseline idêntico.
**Seguir se:** cenários PASTA 4–5 aparecem ligados a ativos e tarefas sem alta relevante de tokens do Planner e sem perda de achados.

### Fase 4 — Modelagem e simulação de ataques (PASTA 6), Prioridade em camadas & Novo ramo a partir de nó *(entregue em parte)*
**Entregue:** `attack_tree`, linha de simulação do worker, `branch_from_node` com consentimento e a interface.
**Só comparação:** a ordem em camadas é gravada em `priority_shadow` e **não está ativa**: o `claim()` segue a ordem anterior. Na
comparação, só o P10 do operador é a camada 1. Uma prioridade menor dada por ele entra na pontuação e pode ser passada pela espera.
**Falta:** rodar o `compare_ranking.py` sobre runs pós-Fase 2 e decidir a ativação.

1. **Attack Trees (PASTA 6):** materializar sobre o grafo da Fase 2 (`task_enqueue`, `parent_refs`, `chain:*`, `derived_from`, `unlocks`, `falsifies`, `superseded`) a árvore de ataque por cenário PASTA 4: raiz (cenário/objetivo), pré-condições AND/OR (sessão, segunda conta, foothold), passos/tarefas e folhas (probes + controle + veredito).
   - Mapear deterministicamente **CWE → CAPEC → MITRE ATT&CK** via `kb.db` (`kb_related`); sem ligação no banco, não inventar.
   - O worker recebe uma linha de simulação: cenário, ramo da árvore, papéis necessários, pré-condições satisfeitas e evidência que encerra o teste.
2. **Prioridade em camadas (validada offline antes de ativar):**
   - Ordem de escolha: **(1)** operador, **(2)** prova de achado (P10 atual), **(3)** pontuação em camadas limitada por origem (`B + We·E + Wr·R + Wp·PASTA − Wd·D + Wage·wait`), **(4)** idade.
   - `R` conta workers distintos (sem auto-endosso) com decaimento por tempo ativo; `wait` evita starvation; `PASTA` (limitado) soma objetivo/conformidade (PASTA 1), KEV/EPSS (PASTA 4) e pré-condição satisfeita da Attack Tree (PASTA 6). Os limites atuais para tarefas sem base, fora do objetivo ou de baixo impacto continuam.
   - Antes de ativar no `claim()`, estender `compare_ranking.py` e rodar em paralelo/offline comparando com a ordem atual.
3. **Retomar de um nó como novo ramo (HITL sob `PentestConsentDialog`):**
   - Novo comando `branch_from_node` (ou modo explícito de `resume` em nó concluído/falsificado/superseded): cria uma nova tarefa `open` ligada via `derived_from` ao nó original, preservando intacto o nó histórico, seu debrief e suas evidências. Passa obrigatoriamente por `PentestConsentDialog` com confirmação explícita.
4. **Interface:** `TasksPage.tsx` mostra camada, parcelas da pontuação, ramo da Attack Tree, badges `CAPEC`/`ATT&CK` e ação *Branch from node* (via `PentestConsentDialog`); `PlanThreats.tsx` exibe a Attack Tree observada (tabela + diagrama) com contraevidências e lacunas.

**Testes:** nenhuma combinação passa o operador; toda tarefa pronta acaba sendo escolhida; replay determinístico; Attack Tree sem técnica ATT&CK inventada; novo ramo preserva o nó original imutável e falha sem consentimento (`confirmed !== true`).
**Seguir se:** no `compare_ranking.py` sobre runs pós-Fase 2, tarefas com achados **confirmados** sobem ou mantêm posição.

### Fase 5 — Contexto enxuto orientado a PASTA *(código entregue; critério não medido)*
**Entregue:** saída de comando do worker limitada a 8.000 bytes, com o resto em arquivo, e Planner por mudanças, com visão completa na abertura, no Resume e a cada 6 passos no máximo.
**Falta:** medir os tokens não cacheados por achado confirmado. `memory_search` e modos de fidelidade ficaram fora.

1. **Workers primeiro**, por serem a maior parte da entrada: medir o que cresce por turno (saída de ferramentas, histórico, releituras) e reduzir com `graph_node_detail` e `expand_digest`, que já existem. O primeiro turno segue limitado a 8.800 caracteres, levando a fatia PASTA da tarefa (fronteira/papéis, cenário, ramo da Attack Tree e pré-condições).
2. **Planner por deltas**, reaproveitando `PropagationLedger` e o `since_rev` do ORIENT, sem um segundo registro de eventos. Visão completa na abertura, no Resume e em intervalos fixos.
3. Manter o prefixo estável: hoje 48–77% da entrada do Planner vem do cache; todos os deltas entram na cauda dinâmica.
4. `memory_search` e modos de fidelidade só se os itens anteriores não bastarem.

**Seguir se:** tokens **não cacheados** por achado confirmado caem pelo menos 25%, sem perda de achados.

### Fase 6 — Análise de risco, impacto de negócio, reteste e risco residual (PASTA 7) *(entregue em parte)*
**Entregue:** impacto, ordem das correções, origem do vetor CVSS, reteste honesto (`D1`), risco residual e exportação pelos 7 estágios.
**Fora:** a ação Retestar (`D2`) e o registro de alterações no alvo (`D3`). A tela lê `target_change`, mas nenhum motor o escreve.
**Falta:** conferir em runs reais se o Markdown explica a run sozinho.

*(Incorpora a Trilha D de `docs/pentest-auditavel-plano.md`.)*

1. **Impacto de negócio e conformidade:** ligar achados **validados** (`validation = validated`, CVSS 4.0 com origem do vetor explícita) aos objetivos/conformidade do PASTA 1, ativo do PASTA 2 e Attack Tree comprovada do PASTA 6, separando *Observado*, *Declarado* e *Inferido*.
2. **Priorização de correções:** ordenar remediação combinando CVSS 4.0 validado, prova executada, exposição de fronteira, impacto de negócio/conformidade e triagem (`open` / `resolved` / `dismissed`).
3. **Reteste honesto e alterações no alvo (`D1`, `D2`, `D3`):**
   - `D1`: login quebrado, timeout ou 502 no reteste vira `inconclusivo`, nunca `corrigido`.
   - `D2`: ação **Retestar** passando por `PentestConsentDialog`; `"efeito não reproduzido"` não fecha o achado automaticamente.
   - `D3`: registro de alterações no alvo (declaradas pelo worker e escritas vistas nos probes) com estado explícito de limpeza.
4. **Risco Residual (`PlanPage.tsx` + export Markdown):** seção dedicada cobrindo **(a)** achados confirmados abertos ou com reteste inconclusivo, **(b)** ameaças em `Indício`, `Inconclusiva`, `Não testada`, `Não verificável daqui` ou `Excluída`, e **(c)** lacunas de recon/visibilidade. Nunca declarar "risco zero" ou "seguro".

**Testes:** 502/login quebrado no reteste vira `inconclusivo`; reteste exige `PentestConsentDialog`; run com 0 achados e lacunas registra risco residual explícito; Baseline mostra `"Não registrado"` onde o motor não coleta o dado.
**Seguir se:** o Markdown exportado da aba `Plan` explica toda a run pelos 7 estágios PASTA sem abrir outra aba.

## 6. Verificação

- Suítes determinísticas offline (sem containers nem API paga): `engine/tests/test_async_swarm.py`, `engine/tests/test_pasta_model.py`, `engine/tests/test_compare_ranking.py` e testes TS em `tests/harnesses/pentest/`.
- Por PR: `PYTHONPATH=src python -m pytest` no engine, `bun run check`, `bun run test:package` e prova de **Baseline idêntico** sem regenerar golden.
- Comparação antes/depois em laboratório (aprovada pelo operador, sem limite de runs pagas): pelo menos 3 runs por lado no mesmo alvo, medindo abertura, cauda por causa, ocupação em tempo ativo, recusas por regra, tokens não cacheados, cobertura de Attack Trees, taxa de `"Não previsto pelo modelo"` e **achados confirmados**. Ocupação alta com menos achados é regressão.
