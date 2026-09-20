#!/bin/bash
# Gera eventos de comportamento normal de arquivo, para dataset de treino do Isolation Forest

for i in $(seq 1 40); do
  ACAO=$((RANDOM % 3))
  ARQ="arquivo_$((RANDOM % 15)).txt"
  TAMANHO=$((RANDOM % 500 + 10))

  if [ "$ACAO" -eq 0 ]; then
    # Criação: gera um arquivo com tamanho pseudo-aleatório
    docker exec container-alvo bash -c "head -c $TAMANHO /dev/urandom | base64 > /root/dados_empresa/$ARQ"
    echo "[$i] Criado: $ARQ ($TAMANHO bytes)"
  elif [ "$ACAO" -eq 1 ]; then
    # Modificação: acrescenta conteúdo a um arquivo existente (ou cria se não existir)
    docker exec container-alvo bash -c "head -c $TAMANHO /dev/urandom | base64 >> /root/dados_empresa/$ARQ"
    echo "[$i] Modificado: $ARQ (+$TAMANHO bytes)"
  else
    # Exclusão: remove se existir, silenciosamente ignora se não
    docker exec container-alvo bash -c "rm -f /root/dados_empresa/$ARQ"
    echo "[$i] Removido (se existia): $ARQ"
  fi

  # Intervalo humano entre 1 e 8 segundos
  sleep $((RANDOM % 8 + 1))
done
