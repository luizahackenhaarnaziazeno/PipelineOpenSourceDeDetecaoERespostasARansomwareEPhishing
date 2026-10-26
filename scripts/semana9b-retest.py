#!/usr/bin/env python3
"""
Semana 9b - re-teste dos 5 casos problematicos (R5, P3, P4, B1, B4).
Corrige: bug de quoting no corpo grande do phishing; contaminacao da
janela de correlacao de 60s por falta de espacamento entre testes.
Acrescenta linhas ao docs/semana9b_testes_variados.csv existente.
"""
import subprocess, time, json, csv, os, re

REPO_ROOT = subprocess.run(["git", "rev-parse", "--show-toplevel"], capture_output=True, text=True).stdout.strip() or "."
OUT_CSV = os.path.join(REPO_ROOT, "docs", "semana9b_testes_variados.csv")

MANAGER = "single-node-wazuh.manager-1"
ALVO = "container-alvo"
ATACANTE = "container-atacante"
ALERTS_PATH = "/var/ossec/logs/alerts/alerts.json"
POLL_INTERVAL = 1.5
RANSOMWARE_SCRIPT = f"{REPO_ROOT}/pipeline/ransomware-poc/ransomware-poc.sh"
REVERTER_SCRIPT = f"{REPO_ROOT}/pipeline/ransomware-poc/reverter.sh"
QUARENTENA = 70  # segundos de silencio antes de testes que tocam dados_empresa, > timeframe=60s da regra 100011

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

def wait_for_new_alert(rule_id, baseline_count, trigger_epoch, timeout):
    waited = 0.0
    while waited < timeout:
        time.sleep(POLL_INTERVAL)
        waited += POLL_INTERVAL
        if count_rule(rule_id) > baseline_count:
            ts = last_alert_timestamp(rule_id)
            return (ts - trigger_epoch) if ts else waited
    return None

def run_trial(grupo, trial_id, descricao, condicao, rule_id, esperado, acao_fn, timeout):
    print(f"\n--- {grupo} / {trial_id} (reteste): {descricao} ---")
    baseline = count_rule(rule_id)
    trigger_epoch = time.time()
    acao_fn()
    delta = wait_for_new_alert(rule_id, baseline, trigger_epoch, timeout)
    detectado = delta is not None
    status = "OK" if detectado == esperado else "DIVERGIU do esperado"
    print(f"  detectado={detectado} (esperado={esperado}) tempo_resposta_s={delta}  [{status}]")
    rows.append({
        "grupo": grupo, "trial": trial_id + "_v2", "descricao": descricao + " (reteste c/ isolamento)",
        "condicao": condicao, "regra": rule_id, "esperado_detectar": esperado, "detectado": detectado,
        "tempo_resposta_s": round(delta, 2) if delta else "",
        "conforme_esperado": detectado == esperado,
    })

def ransomware_ataque(intervalo, maxfiles):
    sh(f'docker exec -i {ATACANTE} ssh -o StrictHostKeyChecking=no root@{ALVO} '
       f'"bash -s -- /root/dados_empresa {intervalo} {maxfiles}" < {RANSOMWARE_SCRIPT}')

def ransomware_reverter():
    sh(f'docker exec -i {ATACANTE} ssh -o StrictHostKeyChecking=no root@{ALVO} '
       f'"bash -s -- /root/dados_empresa" < {REVERTER_SCRIPT}')

def phishing_email(assunto, corpo_cmd):
    sh(f'docker exec {ALVO} bash -c "{corpo_cmd} | mail -s \'{assunto}\' vitima@alvo.lab.local"')

print(f">> Aguardando {QUARENTENA}s de silencio inicial antes do primeiro teste de arquivo...")
time.sleep(QUARENTENA)

run_trial("ransomware", "R5", "abaixo do limiar (2 arquivos, intervalo 0.5s)",
           "intervalo=0.5s, maxfiles=2", "100011", False,
           lambda: ransomware_ataque(0.5, 2), timeout=30)
ransomware_reverter()

print(f">> Aguardando {QUARENTENA}s antes do proximo teste de arquivo (B1)...")
time.sleep(QUARENTENA)

def duas_edicoes():
    sh(f'docker exec {ALVO} bash -c "echo \'edicao A reteste\' >> /root/dados_empresa/relatorio.txt"')
    time.sleep(30)
    sh(f'docker exec {ALVO} bash -c "echo \'edicao B reteste\' >> /root/dados_empresa/notas.txt"')
run_trial("benigno", "B1", "duas edicoes de arquivos diferentes espacadas 30s",
           "2 eventos dentro da janela de 60s, abaixo do limiar de 3", "100011", False,
           duas_edicoes, timeout=40)

print(f">> Aguardando {QUARENTENA}s antes do proximo teste de arquivo (B4)...")
time.sleep(QUARENTENA)

def copiar():
    sh(f'docker exec {ALVO} bash -c "cp /root/dados_empresa/relatorio.txt /root/dados_empresa/relatorio_copia.txt"')
run_trial("benigno", "B4", "copiar/duplicar um arquivo",
           "cp isolado (arquivo novo)", "100011", False, copiar, timeout=30)
sh(f'docker exec {ALVO} bash -c "rm -f /root/dados_empresa/relatorio_copia.txt"')

print("\n>> Testes de phishing (sem dependencia de janela de arquivo, so corrigindo o bug de quoting)")

for i in (3, 4):
    corpo_grande = "yes 'conteudo de phishing simulado ' | head -c 51200"
    run_trial("phishing", f"P{i}", "e-mail com corpo grande (~50KB)",
               "corpo ~50KB", "100020", True,
               lambda: phishing_email(f"Corpo grande S9b {i} v2", corpo_grande), timeout=30)
    time.sleep(10)

with open(OUT_CSV, "a", newline="") as f:
    campos = ["grupo", "trial", "descricao", "condicao", "regra", "esperado_detectar",
              "detectado", "tempo_resposta_s", "conforme_esperado"]
    w = csv.DictWriter(f, fieldnames=campos)
    w.writerows(rows)

print(f"\n>> Linhas adicionadas ao CSV: {OUT_CSV}")
divergencias = [r for r in rows if not r["conforme_esperado"]]
print(f">> {len(rows)} retestes rodados, {len(divergencias)} ainda divergiram do esperado.")
if divergencias:
    for d in divergencias:
        print(f"   - {d['grupo']}/{d['trial']}: {d['descricao']} -> detectado={d['detectado']} (esperado={d['esperado_detectar']})")
