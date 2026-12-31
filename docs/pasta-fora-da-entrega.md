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

## 3. Pronto, mas desligado: prioridade em camadas

O motor calcula a ordem nova e a grava em `priority_shadow`. Tasks a mostra como comparação. Quem escolhe a tarefa continua sendo a
ordem atual.

**Por que não foi ativada:** o critério do plano não foi atendido. No replay de 6 journals locais (542 escolhas), estas foram
as mudanças de posição das 15 tarefas ligadas a achados confirmados:

| Regra | Sobem | Ficam iguais | Descem |
|---|---|---|---|
| Camadas e pontuação | 2 | 9 | 4 |
| Só as camadas | 0 | 15 | 0 |

Esses journals são anteriores à fusão de tarefas e às ameaças, então também não provam que a ordem nova é pior.

**Antes de ativar:**
- Repetir `engine/scripts/compare_ranking.py` com runs feitas depois da Fase 2.
- Decidir o que vale a prioridade do operador abaixo de P10. Hoje só o P10 fica acima da pontuação: uma tarefa que o operador pôs
  em P8 pode ser ultrapassada por outra que esperou mais.

## 4. Critérios que dependem de runs reais

Nada aqui foi medido em alvo de laboratório. Os testes usam modelo e sandbox falsos.

| Critério do plano | Situação |
|---|---|
| Fase 2: recusas por duplicata caem 80% | Não medido |
| Fase 3: ameaças ligadas a tarefas sem alta relevante de tokens nem perda de achados | Não medido |
| Fase 4: tarefas com achado confirmado sobem ou mantêm a posição | Não atendido no replay antigo; falta repetir |
| Fase 5: 25% menos tokens fora do cache por achado confirmado | Não medido |

Medição offline da Fase 5, em caracteres e com os mesmos dados antes e depois. É anterior às correções da revisão, que
acrescentam um pouco de texto a alguns passos:

| | Antes | Depois | Mudança |
|---|---|---|---|
| Worker, texto novo por turno | 3.053 | 2.610 | -14,5% |
| Planner, fora do cache por passo | 9.750 | 7.121 | -27% |
| Planner, total por passo | 11.979 | 16.845 | +41% |

O ganho do Planner só existe com o cache do provedor funcionando. Sem ele, cada passo custa mais do que antes.

**O que falta para medir:** escolher o alvo de laboratório, aprovar o orçamento e fazer pelo menos 3 runs por lado.

## 5. Limites conhecidos do que foi entregue

- **`identity_diff` saiu do worker de autorização.** Um teste limita a lista de ferramentas dele a 20, e `task_enqueue` ocupou a
  vaga. `http_diff` continua lá. Para voltar, é preciso aumentar o limite ou tirar outra ferramenta.
- **`sqli_scan` não vira fraqueza ligada a uma ameaça:** o resultado dele não fica no grafo. Nuclei e Dalfox funcionam.
- **Objetivos e conformidade** saem de padrões fixos em português e inglês. Um texto fora do padrão aparece como "Not
  recorded".
- **Reteste em HTTPS:** o proxy não vê o status da resposta, então vale o que o script imprime. Um script que esconde a falha
  de login e imprime 2xx no controle ainda pode ser lido como corrigido.
- **Novo ramo a partir de uma tarefa** só funciona em run ativa, parada ou pausada, não em run terminada.
- **Depois de um Resume,** a cobertura descreve só a última parte da run. A aba Plan avisa.
