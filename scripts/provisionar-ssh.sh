#!/usr/bin/env bash
# Configura SSH do container-atacante (Kali) para o container-alvo, usado
# pelo Ransomware-PoC (Semana 8) para simular acesso remoto pos-compromisso.
# Idempotente.
set -e

echo ">> Instalando sshd no container-alvo (se necessario)..."
docker exec container-alvo bash -c "
command -v sshd >/dev/null 2>&1 || (export DEBIAN_FRONTEND=noninteractive; apt-get update -qq; apt-get install -y -qq openssh-server > /dev/null)
sed -i 's/^#*PermitRootLogin.*/PermitRootLogin yes/' /etc/ssh/sshd_config
grep -q '^PermitRootLogin yes' /etc/ssh/sshd_config || echo 'PermitRootLogin yes' >> /etc/ssh/sshd_config
mkdir -p /run/sshd /root/.ssh
chown root:root /run/sshd /root/.ssh
chmod 755 /run/sshd
chmod 700 /root/.ssh
service ssh start
"

echo ">> Instalando cliente ssh no container-atacante (se necessario)..."
docker exec container-atacante bash -c "
command -v ssh >/dev/null 2>&1 || (export DEBIAN_FRONTEND=noninteractive; apt-get update -qq; apt-get install -y -qq openssh-client > /dev/null)
[ -f /root/.ssh/id_rsa ] || ssh-keygen -t rsa -N '' -f /root/.ssh/id_rsa -q
"

echo ">> Autorizando a chave do atacante no alvo..."
docker exec container-atacante cat /root/.ssh/id_rsa.pub > /tmp/kali_pubkey.txt
docker cp /tmp/kali_pubkey.txt container-alvo:/root/.ssh/authorized_keys
docker exec container-alvo bash -c "chown root:root /root/.ssh/authorized_keys && chmod 600 /root/.ssh/authorized_keys"
rm -f /tmp/kali_pubkey.txt

echo ">> Testando conexao remota..."
docker exec container-atacante ssh -o StrictHostKeyChecking=no root@container-alvo "echo '   SSH atacante -> alvo: OK'"
