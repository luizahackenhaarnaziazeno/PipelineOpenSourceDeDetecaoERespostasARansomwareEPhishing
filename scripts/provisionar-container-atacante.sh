#!/usr/bin/env bash
# Provisiona o Gophish no container-atacante (Kali) e expoe a porta 3333 via socat.
# Idempotente: reaproveita o binario se ja existir; sempre corrige trusted_origins e reinicia.
set -e
CT=container-atacante
GOPHISH_VERSION="v0.12.1"

if ! docker exec "$CT" test -x /opt/gophish/gophish; then
  echo ">> Baixando Gophish ${GOPHISH_VERSION}..."
  TMPDIR=$(mktemp -d)
  curl -sL -o "$TMPDIR/gophish.zip" \
    "https://github.com/gophish/gophish/releases/download/${GOPHISH_VERSION}/gophish-${GOPHISH_VERSION}-linux-64bit.zip"
  python3 -c "import zipfile; zipfile.ZipFile('$TMPDIR/gophish.zip').extractall('$TMPDIR/gophish')"
  docker exec "$CT" mkdir -p /opt/gophish
  docker cp "$TMPDIR/gophish/." "$CT:/opt/gophish/"
  docker exec "$CT" chmod +x /opt/gophish/gophish
  rm -rf "$TMPDIR"
else
  echo ">> Gophish ja instalado em /opt/gophish, reaproveitando binario."
fi

echo ">> Ajustando config.json (listen 0.0.0.0, trusted_origins)..."
if [ -n "$CODESPACE_NAME" ] && [ -n "$GITHUB_CODESPACES_PORT_FORWARDING_DOMAIN" ]; then
  TRUSTED_HOST="${CODESPACE_NAME}-3333.${GITHUB_CODESPACES_PORT_FORWARDING_DOMAIN}"
else
  TRUSTED_HOST=""
fi
echo "   host confiavel: ${TRUSTED_HOST:-<nao detectado, defina manualmente se necessario>}"

docker exec "$CT" sh -c "sed -i 's/127.0.0.1:3333/0.0.0.0:3333/' /opt/gophish/config.json"
if [ -n "$TRUSTED_HOST" ]; then
  docker exec "$CT" sh -c "sed -i -E 's#\"trusted_origins\": \[[^]]*\]#\"trusted_origins\": [\"$TRUSTED_HOST\"]#' /opt/gophish/config.json"
fi
docker exec "$CT" grep -A2 trusted_origins /opt/gophish/config.json

echo ">> Encerrando processo antigo do Gophish, se houver..."
docker exec "$CT" sh -c '
for p in /proc/[0-9]*; do
  if [ "$(cat $p/comm 2>/dev/null)" = "gophish" ]; then kill -9 $(basename $p) 2>/dev/null || true; fi
done
'
sleep 2

echo ">> Iniciando Gophish em segundo plano..."
docker exec -d "$CT" bash -c "cd /opt/gophish && ./gophish > gophish.log 2>&1"
sleep 6
docker exec "$CT" grep -i "login with" /opt/gophish/gophish.log | tail -1 > /tmp/gophish-login-line.txt || true
if [ -s /tmp/gophish-login-line.txt ]; then
  echo ">> ATENCAO: conta admin foi recriada com senha nova. Leia em: docker exec $CT grep -i 'login with' /opt/gophish/gophish.log"
else
  echo ">> Conta admin ja existente mantida (sem senha nova)."
fi

echo ">> Garantindo redirecionador de porta 3333 (socat)..."
KALI_IP=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}} {{end}}' "$CT" | awk '{print $1}')
if ! pgrep -f "socat TCP-LISTEN:3333" > /dev/null 2>&1; then
  nohup socat TCP-LISTEN:3333,fork,reuseaddr TCP:"$KALI_IP":3333 > /dev/null 2>&1 &
  echo "   socat iniciado (Kali IP: $KALI_IP)"
else
  echo "   socat ja estava rodando."
fi
sleep 2
curl -sk -o /dev/null -w "   painel via Codespace HTTP %{http_code}\n" https://localhost:3333/login

echo ">> Provisionamento do container-atacante (Gophish) concluido."
