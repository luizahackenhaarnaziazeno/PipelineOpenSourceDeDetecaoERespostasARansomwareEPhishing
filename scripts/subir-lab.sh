#!/usr/bin/env bash
# Sobe o laboratorio completo apos hibernacao/reinicio do Codespace, sem recriar
# containers (o que apagaria o agente Wazuh e os servicos instalados).
set -e
cd "$(git rev-parse --show-toplevel 2>/dev/null || echo .)"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

echo "== 1/6: subindo containers (sem recriar) =="
docker compose up -d --no-recreate
docker compose -f pipeline/siem/single-node/docker-compose.yml up -d --no-recreate

echo "== 2/6: religando agente Wazuh no container-alvo =="
docker exec container-alvo /var/ossec/bin/wazuh-control restart | tail -6
sleep 10
docker exec container-alvo /var/ossec/bin/wazuh-control status

echo "== 3/6: parando Dashboard do Wazuh (bug de login conhecido, so consome RAM) =="
docker stop single-node-wazuh.dashboard-1 2>/dev/null || true

echo "== 3.5/6: SSH atacante -> alvo (Ransomware-PoC) =="
bash "$SCRIPT_DIR/provisionar-ssh.sh"

echo "== 4/6: Postfix + Dovecot + Roundcube (container-alvo) =="
bash "$SCRIPT_DIR/provisionar-container-alvo.sh"

echo "== 5/6: Gophish (container-atacante) =="
bash "$SCRIPT_DIR/provisionar-container-atacante.sh"

echo "== 6/6: TheHive (SOAR) =="
echo "   Parado por padrao para economizar RAM. Para subir: docker compose -f pipeline/soar/docker-compose.yml up -d"

echo ""
echo "== Lab no ar. Resumo =="
docker ps --format "table {{.Names}}\t{{.Status}}"
