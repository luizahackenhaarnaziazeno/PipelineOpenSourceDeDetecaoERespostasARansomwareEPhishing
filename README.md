# Pipeline Open Source de Detecção e Resposta a Ransomware e Phishing

> Pipeline de segurança construído inteiramente com ferramentas open source —
> **Wazuh**, **Isolation Forest** e **TheHive** — validado como alternativa
> viável para pequenas empresas sem orçamento para soluções corporativas pagas.

## Visão geral

Este repositório contém o pipeline de detecção e resposta automatizada
desenvolvido no Trabalho de Conclusão de Curso (TCC II) em Ciência da
Computação, PUCRS. O ambiente simula uma pequena empresa monitorada pelo
Wazuh, com detecção complementar por anomalia (Isolation Forest) e gestão de
casos pelo TheHive.

## Arquitetura

```
Container Atacante (Kali)
        │ ataques simulados
        ▼
Container Alvo (Ubuntu)
  ├─ Wazuh (coleta + regras MITRE ATT&CK T1486 / T1566)
  ├─ Isolation Forest (detecção de anomalias — variantes desconhecidas)
  ├─ Postfix (SMTP interno para simulação de phishing)
  └─ TheHive (gestão de casos para decisões de alto impacto)
```

## Como rodar (GitHub Codespaces)

```bash
# 1. Abra o repositório em um Codespace
# 2. O devcontainer.json sobe os dois containers automaticamente
docker compose up -d

# 3. Treine o modelo Isolation Forest sobre logs de operação normal
python isolation_forest/train_isolation_forest.py \
  --logs dados/wazuh_logs.csv \
  --window-days 30 \
  --out isolation_forest_model.pkl

# 4. Execute as simulações de ataque (ransomware/phishing)
./scripts/run_simulacoes.sh

# 5. Compare o ganho do Isolation Forest sobre as regras do Wazuh
python evaluation/compare_wazuh_vs_isolationforest.py \
  --testes dados/testes_wazuh_isolation_forest.csv \
  --model isolation_forest_model.pkl \
  --out resultados/comparativo.csv
```

## Resultados principais

| Métrica | Resultado |
|---|---|
| Recall das regras do Wazuh sobre 115 eventos positivos | 100% |
| Recall do Isolation Forest sobre 115 eventos positivos | 6,1% |
| Recall combinado Wazuh + Isolation Forest | 100% |
| Eventos reais avaliados no comparativo | 706 |
| Ganho atribuível ao Isolation Forest | 0 pontos percentuais nesta base |

Os arquivos [resultados/comparativo.csv](resultados/comparativo.csv) e
[resultados/comparativo_bateria.csv](resultados/comparativo_bateria.csv)
contêm os resultados das duas formas de detecção separadamente.

### Como interpretar o comparativo

- `Wazuh_detectou` indica se uma regra do Wazuh marcou o evento.
- `Isolation_Forest_detectou` indica se o modelo classificou o evento como
  anomalia (`-1` no `predict` do modelo).
- `Wazuh_ou_Isolation_Forest_detectou` representa a detecção combinada:
  verdadeiro quando pelo menos um dos dois mecanismos detecta o evento.
- `Isolation_Forest_anomaly_score` é o score de decisão do modelo. Scores
  menores indicam maior anomalia.
- `Wazuh_tempo_resposta_ms` registra o tempo medido durante a bateria de testes
  entre a geração do evento e o alerta correspondente.
- `Isolation_Forest_tempo_inferencia_ms` registra o tempo medido para executar
  a inferência do modelo. Para a bateria de 15 casos, o benchmark local foi
  aproximadamente **10–12 ms por inferência única aquecida**.

Esses tempos representam categorias diferentes e não devem ser comparados
diretamente sem contexto. O tempo do Wazuh inclui a detecção de regras e o
processamento da plataforma; o tempo do Isolation Forest mede somente o
processamento do modelo após a preparação das features.

Nesta versão, o Isolation Forest não aumentou o recall sobre os positivos
já detectados pelo Wazuh, mas a coluna
`Isolation_Forest_detectou` permite verificar quais eventos benignos ou
anômalos o modelo classifica por conta própria.

> Os benchmarks de mercado comparados (IBM Cost of a Data Breach 2026, Mandiant
> M-Trends 2026, SANS SOC Survey 2025) e as limitações da comparação estão
> detalhados no TCC, Capítulo 5.

## Estrutura do repositório

```
.
├── wazuh/                  # Regras de detecção (T1486, T1566)
├── isolation_forest/       # Treinamento e inferência do modelo de anomalias
├── thehive/                # Configuração de observáveis e casos
├── evaluation/             # Scripts de validação e comparação
├── dados/                  # Logs e CSVs de teste (não versionar dados sensíveis)
├── resultados/             # Saídas das baterias de teste
└── devcontainer.json       # Ambiente reproduzível (GitHub Codespaces)
```

## Requisitos mínimos de infraestrutura

- Wazuh (implantação "tudo em um"): 2 núcleos de CPU, 4 GB de RAM (mínimo)
- TheHive (perfil Docker Compose): 4 vCPUs, 8 GB de RAM (mínimo)
- Combinado: ~6 núcleos de CPU, 12 GB de RAM

## Licença

Projeto acadêmico — TCC II, Bacharelado em Ciência da Computação, PUCRS.