#!/usr/bin/env python3
"""
Semana 9 - coleta de metricas do pipeline (TCC II).
Roda 5 repeticoes de Cenario 1 (phishing), 5 de Cenario 2 (ransomware) e
5 atividades benignas, medindo deteccao e tempo de resposta. Salva CSV em
docs/semana9_metricas.csv.
"""
import subprocess, time, json, csv, sys, os, re

REPO_ROOT = subprocess.run(["git", "rev-parse", "--show-toplevel"], capture_output=True, text=True).stdout.strip() or "."
OUT_CSV = os.path.join(REPO_ROOT, "docs", "semana9_metricas.csv")
os.makedirs(os.path.dirname(OUT_CSV), exist_ok=True)

MANAGER = "single-node-wazuh.manager-1"
ALVO = "container-alvo"
ATACANTE = "container-atacante"
ALERTS_PATH = "/var/ossec/logs/alerts/alerts.json"
POLL_INTERVAL = 1.5
POLL_TIMEOUT = 30

def sh(cmd, input_text=None, check=False):
    return subprocess.run(cmd, shell=True, input=input_text, capture_output=True, text=True)

def count_rule(rule_id):
    r = sh(f'docker exec {MANAGER} grep -c \'"id":"{rule_id}"\' {ALERTS_PATH}')
    try:
        return int(r.stdout.strip())
    except ValueError:
        return 0

def last_alert_timestamp(rule_id):
    r = sh(f'docker exec {MANAGER} bash -c "grep \'\\"id\\":\\"{rule_id}\\"\' {ALERTS_PATH} | tail -1"')
    line = r.stdout.strip()
    if not line:
        return None
    try:
        data = json.loads(line)
        ts = data["timestamp"]
        ts = re.sub(r'\.\d+', '', ts)
        import datetime
        dt = datetime.datetime.strptime(ts, "%Y-%m-%dT%H:%M:%S%z")
        return dt.timestamp()
    except Exception as e:
        print(f"   (aviso: nao consegui parsear timestamp do alerta: {e})")
        return None

def wait_for_new_alert(rule_id, baseline_count, trigger_epoch, timeout=POLL_TIMEOUT):
    waited = 0.0
    while waited < timeout:
        time.sleep(POLL_INTERVAL)
        waited += POLL_INTERVAL
        if count_rule(rule_id) > baseline_count:
            ts = last_alert_timestamp(rule_id)
            if ts:
                return ts - trigger_epoch
            return waited
    return None

rows = []

print("=== Fase A: Cenario 1 (phishing) - 5 repeticoes ===")
for i in range(1, 6):
    baseline = count_rule("100020")
    trigger_epoch = time.time()
    sh(f'docker exec {ALVO} bash -c "echo \'teste metrica {i}\' | mail -s \'Teste Semana9 {i}\' vitima@alvo.lab.local"')
    delta = wait_for_new_alert("100020", baseline, trigger_epoch)
    detected = delta is not None
    print(f"  trial {i}: detectado={detected}  tempo_resposta_s={delta}")
    rows.append({"cenario": "phishing", "trial": i, "regra": "100020", "detectado": detected,
                 "tempo_resposta_s": round(delta, 2) if delta else ""})
    time.sleep(10)

print("=== Fase B: Cenario 2 (ransomware) - 5 repeticoes ===")
for i in range(1, 6):
    baseline = count_rule("100011")
    trigger_epoch = time.time()
    sh(f'docker exec -i {ATACANTE} ssh -o StrictHostKeyChecking=no root@{ALVO} '
       f'"bash -s -- /root/dados_empresa" < {REPO_ROOT}/pipeline/ransomware-poc/ransomware-poc.sh')
    delta = wait_for_new_alert("100011", baseline, trigger_epoch)
    detected = delta is not None
    print(f"  trial {i}: detectado={detected}  tempo_resposta_s={delta}")
    rows.append({"cenario": "ransomware", "trial": i, "regra": "100011", "detectado": detected,
                 "tempo_resposta_s": round(delta, 2) if delta else ""})
    sh(f'docker exec -i {ATACANTE} ssh -o StrictHostKeyChecking=no root@{ALVO} '
       f'"bash -s -- /root/dados_empresa" < {REPO_ROOT}/pipeline/ransomware-poc/reverter.sh')
    time.sleep(5)

print("=== Fase C: atividade benigna - 5 repeticoes (teste de falso positivo) ===")
for i in range(1, 6):
    baseline_11 = count_rule("100011")
    baseline_30 = count_rule("100030")
    sh(f'docker exec {ALVO} bash -c "echo \'edicao de rotina {i}\' >> /root/dados_empresa/relatorio.txt"')
    time.sleep(8)
    fp_11 = count_rule("100011") > baseline_11
    fp_30 = count_rule("100030") > baseline_30
    print(f"  trial {i}: falso_positivo_100011={fp_11}  falso_positivo_100030={fp_30}")
    rows.append({"cenario": "benigno", "trial": i, "regra": "100011/100030",
                 "detectado": fp_11 or fp_30, "tempo_resposta_s": ""})
    time.sleep(65)

with open(OUT_CSV, "w", newline="") as f:
    w = csv.DictWriter(f, fieldnames=["cenario", "trial", "regra", "detectado", "tempo_resposta_s"])
    w.writeheader()
    w.writerows(rows)

print(f"\n>> CSV salvo em: {OUT_CSV}")
