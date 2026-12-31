# PASTA e swarm assíncrono: o que ficou fora da entrega

Complemento de [swarm-assincrono-plano.md](swarm-assincrono-plano.md), de 2026-12-31. Lista o que o plano prevê e esta
entrega não contém, por que ficou fora e o que falta para fazer.

## 1. Fora por decisão do operador (2026-12-31)

### D2: ação Retestar

**O que seria:** um botão no achado confirmado que abre o `PentestConsentDialog` e dispara uma run só de reteste, com a
prova salva e o controle dela.

**Por que ficou fora:** um classificador de segurança do assistente interrompeu a implementação antes de qualquer edição. Não
se sabe qual trecho causou a parada. O operador decidiu seguir sem esta parte.

**O que funciona hoje:** o motor já retesta os itens que recebe em `known_issues`, e o resultado ficou honesto (D1). Falta o
caminho a partir do dashboard.

**O que falta fazer:**
- O dashboard nunca envia `known_issues`: `HarnessEngagement`, em `runner.ts`, não tem o campo.
- O motor não tem um modo só de reteste.
- `launch()`, em `pentests.ts`, exige um modelo funcionando, mesmo que o reteste não chame nenhum.
- `findings()` usa a última run terminada que está completa ou tem achados. Uma run só de reteste esconderia os achados
  originais se não fosse excluída dessa escolha.
- "Não reproduzido" não pode fechar o achado: a triagem continua sendo decisão do operador.

### D3: registro de alterações no alvo

**O que seria:** a lista do que o teste alterou no alvo, declarado pelo worker ou visto nas requisições gravadas, com o estado da
limpeza: "desfeito, segundo o testador", "pendente" ou "desconhecido", nunca "verificado".

**Por que ficou fora:** estava na mesma tarefa interrompida do D2, e a decisão foi a mesma.

**O que aparece hoje:** a aba Plan já sabe ler o evento `target_change`, mas nenhum motor o escreve. A tela mostra
"Not recorded", o que não quer dizer que nada foi alterado. Até lá, a limpeza precisa ser conferida à mão.

**O que falta fazer:**
- Escrever o evento no motor, só no ARTEX-FULL.
- Conferir se os campos de `probes.jsonl` bastam para reconhecer escritas.
- Separar escrita de login, busca e consulta GraphQL. Na dúvida, chamar de "possível alteração".

## 2. Fora pelo próprio plano

- **Correlação com SAST:** `src/harnesses/code-scanning/` continua isolado (seção 3 do plano).
- **Campos de conformidade no formulário:** objetivos e conformidade vêm só das notas existentes.
- **Pausa automática por família de tarefas:** os sensores continuam só aconselhando.
- **`memory_search` e modos de fidelidade:** só entram se a redução de contexto da Fase 5 não bastar.
