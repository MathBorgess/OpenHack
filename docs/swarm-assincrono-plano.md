# Swarm assíncrono (ARTEX-FULL): plano revisado

> Revisão de 2026-12-31 do plano "Swarm Assíncrono Zero-Bubble", conferida contra o código da
> branch `feat/read-only-run-audit` e contra as runs locais. **Nada deste plano está implementado.**
> Vale só para `artex_full` com `cognition: true`; o Baseline continua byte-idêntico.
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
| Reabrir com qualquer `parent_ref` novo | Todo debrief tem id novo: reabriria sem fim | Só com mudança concreta, e com limite |
| Interface na fase 4 | Tasks, Live e Trace já leem os estados; um estado desconhecido sumiria da tela | Cada fase entrega a sua interface |
| "Sem colisão com a Audit" | A Audit e as intervenções já estão nesta branch | Estender as telas atuais |

## 2. Medições

Runs locais com cognição. Servem de referência, não de benchmark: alvos, modelos e durações variam.

- **Abertura:** 16–92 s até a primeira tarefa nas partes normais; cerca de 0,1 s nas partes por lote.
- **Meio:** espera acima de 5 s é minoria das trocas. Na parte com 16 workers, somou menos de 1% do tempo.
- **Cauda:** em uma parte com 8 workers, 15.676 s de 24.572 s (64%) ficaram com workers que não pegaram mais nada.
- **Silêncios longos** (até 16 h): todos os que passam de 10 min terminam no evento de início do processo.
  São intervalos entre parar e retomar, não espera do swarm. As métricas precisam descontá-los.
- **Recusas:** "duplicate of intent" aparece repetidamente. Hoje a proposta é descartada junto com a evidência que trazia.

**Ainda não sabemos** quanto da cauda é falta real de trabalho e quanto é saída cedo demais. O código
permite a segunda: `_work` (`swarm.py`) encerra o worker quando não há tarefa `open` ou `claimed`,
mesmo com o Planner no meio de uma chamada que vai criar outras. A fase 0 mede isso.

## 3. Regras fixas

- Escopo, pacing, marcador `X-OpenHack-Engagement`, OAST, modo não destrutivo, autorização e registro não mudam.
- Steer, kill, review, retomada e allowlist continuam passando pelo `PentestConsentDialog`.
- Sensores aconselham. As pausas automáticas continuam sendo as atuais (`fail_loop` e `refused_loop`), e só da própria tarefa.
  Pausar a família inteira, como no plano original, ampliaria esse poder (ver decisão 2).
- O teto de tarefas não acelera tráfego: o proxy segue controlando o ritmo.
- Sem mudança no Baseline: um teste compara prompts, ferramentas e journal antes e depois.

## 4. Fases

Cada fase é um PR separado, com a própria interface e um critério para seguir.

### Fase 0 — Medir e desbloquear o operador

1. Registrar por worker: `idle_start`/`idle_end` com motivo (`opening`, `empty_queue`, `planner_in_flight`, `exit`),
   em tempo ativo, sem os intervalos entre parar e retomar.
2. Registrar as recusas por motivo e os tokens por papel e por parte.
3. Tirar a leitura de `hitl-commands.jsonl` de dentro do `Planner.tick`. Hoje o `tick` segura `_lock` durante a
   chamada ao modelo, e kill, steer e review esperam a resposta. Uma thread curta aplica os comandos usando só o lock do grafo.

**Testes:** com um modelo falso que demora, um kill e uma review são aplicados antes da resposta; nenhum comando roda duas vezes.
**Seguir se:** comando aplicado em até 2 s com o Planner ocupado, e a cauda separada por causa.

### Fase 1 — Abertura e saída

1. **Saída primeiro:** o worker só encerra se não há tarefa viva, o Planner não está em chamada nem com mudança pendente,
   e uma rodada completa terminou sem criar trabalho. Prazo, quota, recusa e CTF continuam encerrando na hora.
2. **Abertura assíncrona:** os workers começam com o que o recon determinístico já justifica (`seed_dag`), enquanto o ORIENT roda.
   As famílias genéricas entram depois do ORIENT, em P2–P3, como hoje; se ele falhar ou demorar demais, entram como reserva.
3. **Reposição:** acordar o Planner quando `open < 2 × workers`, com teto `max_open = max(4 × workers, 16)` para todos os produtores.
   Sem trabalho novo justificável, a fila pode esvaziar: não inventar tarefa para atingir a marca.
4. **`seq` monotônico** no journal, com leitura dos journals antigos.
5. **Estado `superseded`** só para tarefas `open`, com referência à substituta. O Planner deixa de encerrar tarefas `claimed`;
   o operador ainda pode. Atualizar juntos os consumidores Python, `shared/pentest.ts`, Tasks, Live, Graph e Soundwave.

`paused` fica fora: `blocked` com motivo e `resume_intent` já cobrem o caso.

**Testes:** fila vazia com Planner em voo não encerra worker; Planner que falha sempre ainda termina a run; replay mantém o `seq`;
corrida entre `claim` e `supersede` tem um único vencedor.
**Seguir se:** abertura mediana ≤ 5 s, cauda por saída precoce igual a zero e nenhuma perda de achados na comparação.

### Fase 2 — Juntar em vez de recusar

1. Trocar a recusa por fusão: a tarefa existente recebe a nova evidência e a origem. Hash exato como atalho, depois `_find_duplicate_intent`.
2. A fusão nunca altera o foco de uma tarefa `claimed`: a evidência chega pelo mesmo canal de `news()` usado pelas reviews.
3. Reabrir conhecimento negativo só com credencial nova, outro nível de ator ou probe com resultado diferente; no máximo 2 vezes por chave.
4. Ferramenta `task_enqueue` para workers: profundidade ≤ 3, até 2 filhas por tarefa, sujeita ao `max_open`, ao dedup e ao escopo. Exige evidência.

**Testes:** duas propostas iguais viram uma tarefa com duas evidências; debrief novo sozinho não reabre; o limite de filhas resiste a chamadas paralelas.
**Seguir se:** recusas por duplicata caem pelo menos 80% sem aumento de tarefas repetidas.

### Fase 3 — Prioridade em camadas

Ordem de escolha: **(1)** operador, **(2)** prova de achado (P10 atual), **(3)** pontuação, **(4)** idade.

- A pontuação usa os termos do plano (`B + We·E + Wr·R − Wd·D`), mas limitada por origem, para a ordem declarada valer de fato.
- `R` conta workers distintos. O autor da tarefa não endossa a si mesmo.
- O endosso decai por tempo ativo. A espera soma pontos, para tarefas antigas não ficarem para sempre no fim.
- Os limites atuais para tarefas sem base, fora do objetivo ou de baixo impacto continuam.
- Tasks mostra a camada e as parcelas da pontuação.

Antes de ativar, calcular a nova ordem em paralelo e só registrá-la, comparando com a atual.

**Testes:** nenhuma combinação passa a prioridade do operador; toda tarefa pronta acaba sendo escolhida; o mesmo journal gera a mesma ordem.
**Seguir se:** na comparação, as tarefas que geraram achados sobem ou mantêm a posição.

### Fase 4 — Contexto

1. **Workers primeiro**, por serem a maior parte da entrada: medir o que cresce por turno (saída de ferramentas, histórico, releituras) e
   reduzir com `graph_node_detail` e `expand_digest`, que já existem. O primeiro turno já é limitado a 8.800 caracteres.
2. **Planner por deltas**, reaproveitando `PropagationLedger` e o `since_rev` do ORIENT, sem um segundo registro de eventos.
   Visão completa na abertura, no Resume e em intervalos fixos.
3. Manter o prefixo estável: hoje 48–77% da entrada do Planner vem do cache, e um delta mal posicionado pode sair mais caro.
4. `memory_search` e modos de fidelidade só se os itens anteriores não bastarem.

**Seguir se:** tokens **não cacheados** por achado confirmado caem pelo menos 25%, sem perda de achados.

## 5. Verificação

- Novo `engine/tests/test_async_swarm.py`, com relógio e modelo falsos: sem containers nem API paga.
- Por PR: pytest do engine, `bun run check`, `bun run test:package` e a prova de Baseline idêntico.
- Comparação antes/depois no mesmo alvo de laboratório, com pelo menos 3 runs por lado. Isso gasta modelo e precisa da sua aprovação.
- Métricas: abertura, cauda por causa, ocupação em tempo ativo, recusas, tokens não cacheados e **achados confirmados**.
  Ocupação alta com menos achados é regressão.

## 6. Decisões em aberto

1. **Início:** recomendo as fases 0 e 1 primeiro, e decidir o resto com os dados delas.
2. **Pausa por família:** recomendo não fazer. Exigiria mudar a regra do `AGENTS.md`, que é decisão sua.
3. **Alvo e orçamento** das runs de comparação.
4. **Retomar de um nó como novo ramo:** recomendo um plano próprio; envolve consentimento e histórico, não a fila.
