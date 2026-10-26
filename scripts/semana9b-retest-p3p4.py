#!/usr/bin/env python3
"""Semana 9b - reteste final de P3/P4 (corpo grande), apos corrigir
o bug de quoting e reiniciar o Postfix que tinha caido."""
import subprocess, time, json, csv, os, re

REPO_ROOT = subprocess.run(["git", "rev-parse", "--show-toplevel"], capture_output=True, text=True).stdout.strip() or "."
OUT_CSV = os.path.join(REPO_ROOT, "docs", "semana9b_testes_variados.csv")

MANAGER = "single-node-wazuh.manager-1"
ALVO = "container-alvo"
ALERTS_PATH = "/var/ossec/logs/alerts/alerts.json"
POLL_INTERVAL = 1.5

rows = []

def sh(cmd):
    return subprocess.run(cmd, shell=True, capture_output=True, text=True)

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
        ts = re.sub(r'\.\d+', '', data["timestamp"])
        import datetime
        return datetime.datetime.strptime(ts, "%Y-%m-%dT%H:%M:%S%z").timestamp()
    except Exception as e:
        print(f"   (aviso: nao consegui parsear timestamp: {e})")
        return None

def wait_for_new_alert(rule_id, baseline_count, trigger_epoch, timeout=30):
    waited = 0.0
    while waited < timeout:
        time.sleep(POLL_INTERVAL)
        waited += POLL_INTERVAL
        if count_rule(rule_id) > baseline_count:
            ts = last_alert_timestamp(rule_id)
            return (ts - trigger_epoch) if ts else waited
    return None

def run_trial(trial_id):
    print(f"\n--- phishing / {trial_id} (reteste v3) ---")
    baseline = count_rule("100020")
    trigger_epoch = time.time()
    sh(f'docker exec {ALVO} sh -c \'i=0; while [ $i -lt 2000 ]; do printf "conteudo de phishing simulado. "; '
       f'i=$((i+1)); done | mail -s "Corpo grande {trial_id} v3" vitima@alvo.lab.local\'')
    delta = wait_for_new_alert("100020", baseline, trigger_epoch)
    detectado = delta is not None
    print(f"  detectado={detectado} tempo_resposta_s={delta}  [{'OK' if detectado else 'DIVERGIU'}]")
    rows.append({
        "grupo": "phishing", "trial": trial_id + "_v3",
        "descricao": "e-mail com corpo grande (~60KB) (reteste final)",
        "condicao": "corpo ~60KB via loop while", "regra": "100020",
        "esperado_detectar": True, "detectado": detectado,
        "tempo_resposta_s": round(delta, 2) if delta else "",
        "conforme_esperado": detectado == True,
    })
    time.sleep(10)

run_trial("P3")
run_trial("P4")

with open(OUT_CSV, "a", newline="") as f:
    campos = ["grupo", "trial", "descricao", "condicao", "regra", "esperado_detectar",
              "detectado", "tempo_resposta_s", "conforme_esperado"]
    w = csv.DictWriter(f, fieldnames=campos)
    w.writerows(rows)

print(f"\n>> Linhas adicionadas ao CSV: {OUT_CSV}")
