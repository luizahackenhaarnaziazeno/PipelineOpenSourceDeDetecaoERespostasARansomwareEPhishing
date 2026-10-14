#!/usr/bin/env bash
# Provisiona Postfix + Dovecot + Apache/Roundcube no container-alvo.
# Idempotente: pode rodar várias vezes sem quebrar nada já configurado.
set -e
CT=container-alvo

echo ">> Instalando pacotes (Postfix, Dovecot, Apache, Roundcube)..."
docker exec "$CT" bash -c '
export DEBIAN_FRONTEND=noninteractive
echo "postfix postfix/main_mailer_type select Internet Site" | debconf-set-selections
echo "postfix postfix/mailname string alvo.lab.local" | debconf-set-selections
echo "roundcube-core roundcube/dbconfig-install boolean true" | debconf-set-selections
echo "roundcube-core roundcube/database-type select sqlite3" | debconf-set-selections
apt-get update -qq
apt-get install -y -qq postfix mailutils dovecot-imapd apache2 libapache2-mod-php roundcube-core roundcube-sqlite3 curl > /tmp/apt-provisionar.log 2>&1
echo "pacotes OK"
'

echo ">> Configurando Postfix (log em /var/log/mail.log)..."
docker exec "$CT" bash -c '
postconf -e "maillog_file=/var/log/mail.log" "myhostname=alvo.lab.local" "mydestination=alvo.lab.local, localhost" "inet_interfaces=all" "mynetworks_style=subnet"
id vitima >/dev/null 2>&1 || useradd -m vitima
'

echo ">> Configurando Dovecot (IMAP para a vitima)..."
docker exec "$CT" bash -c '
cat > /etc/dovecot/conf.d/99-lab.conf <<CONF
disable_plaintext_auth = no
ssl = no
auth_mechanisms = plain login
mail_location = mbox:~/mail:INBOX=/var/mail/%u
mail_privileged_group = mail
CONF
'

echo ">> Configurando Roundcube (webmail)..."
docker exec "$CT" bash -c '
grep -q "default_host.*localhost" /etc/roundcube/config.inc.php || cat >> /etc/roundcube/config.inc.php <<PHP

\$config["default_host"] = "localhost";
\$config["smtp_server"] = "localhost";
\$config["smtp_port"] = 25;
\$config["smtp_user"] = "";
\$config["smtp_pass"] = "";
PHP
echo "ServerName localhost" > /etc/apache2/conf-available/servername.conf
a2enconf servername > /dev/null 2>&1 || true
[ -e /etc/apache2/conf-enabled/roundcube.conf ] || a2enconf roundcube > /dev/null 2>&1 || true
cat > /etc/apache2/conf-available/roundcube-lab.conf <<CONF
Alias /roundcube /var/lib/roundcube/public_html
<Directory /var/lib/roundcube/public_html>
    Options +FollowSymLinks
    DirectoryIndex index.php
    Require all granted
</Directory>
CONF
a2enconf roundcube-lab > /dev/null 2>&1 || true
'

echo ">> Definindo senha da vitima (laboratorio)..."
docker exec "$CT" bash -c "echo 'vitima:Vitima@2026' | chpasswd"

echo ">> Garantindo localfile do mail.log no agente Wazuh (uma única vez)..."
docker exec "$CT" bash -c '
grep -q "/var/log/mail.log" /var/ossec/etc/ossec.conf || \
  sed -i "s#</ossec_config>#  <localfile>\n    <log_format>syslog</log_format>\n    <location>/var/log/mail.log</location>\n  </localfile>\n</ossec_config>#" /var/ossec/etc/ossec.conf
grep -c "/var/log/mail.log" /var/ossec/etc/ossec.conf
'

echo ">> Subindo servicos..."
docker exec "$CT" bash -c '
service postfix start 2>&1 | tail -2
service dovecot start 2>&1 | tail -2
service apache2 start 2>&1 | tail -2
'
echo ">> Provisionamento do container-alvo concluido."
