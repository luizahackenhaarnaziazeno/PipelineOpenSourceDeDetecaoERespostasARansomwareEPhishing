#!/usr/bin/env python3
"""
Semana 9b - testes variados do pipeline (TCC II).
15 testes cobrindo condicoes diferentes das do primeiro lote:
 - Ransomware: ataque agressivo, no limiar exato da regra 100011 (frequency=3),
   abaixo do limiar, e evasao lenta (intervalo > timeframe=60s).
 - Phishing: rajada de e-mails, corpo grande, concorrente com atividade benigna.
 - Benigno: duas edicoes espacadas (abaixo do limiar), rename, copia.
Salva docs/semana9b_testes_variados.csv
"""
import subprocess, time, json, csv, os, re

REPO_ROOT = subprocess.run(["git", "rev-parse", "--show-toplevel"], capture_output=True, text=True).stdout.strip() or "."
OUT_CSV = os.path.join(REPO_ROOT, "docs", "semana9b_testes_variados.csv")
os.makedirs(os.path.dirname(OUT_CSV), exist_ok=True)

MANAGER = "single-node-wazuh.manager-1"
ALVO = "container-alvo"
ATACANTE = "container-atacante"
ALERTS_PATH = "/var/ossec/logs/alerts/alerts.json"
POLL_INTERVAL = 1.5
RANSOMWARE_SCRIPT = f"{REPO_ROOT}/pipeline/ransomware-poc/ransomware-poc.sh"
REVERTER_SCRIPT = f"{REPO_ROOT}/pipeline/ransomware-poc/reverter.sh"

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
    print(f"\n--- {grupo} / {trial_id}: {descricao} ---")
    baseline = count_rule(rule_id)
    trigger_epoch = time.time()
    acao_fn()
    delta = wait_for_new_alert(rule_id, baseline, trigger_epoch, timeout)
    detectado = delta is not None
    status = "OK" if detectado == esperado else "DIVERGIU do esperado"
    print(f"  detectado={detectado} (esperado={esperado}) tempo_resposta_s={delta}  [{status}]")
    rows.append({
        "grupo": grupo, "trial": trial_id, "descricao": descricao, "condicao": condicao,
        "regra": rule_id, "esperado_detectar": esperado, "detectado": detectado,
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

print("=== GRUPO RANSOMWARE (6 testes, calibrados na regra 100011: frequency=3, timeframe=60) ===")

for i in (1, 2):
    run_trial("ransomware", f"R{i}", "ataque agressivo rapido (todos os arquivos, intervalo 0.1s)",
               "intervalo=0.1s, maxfiles=todos", "100011", True,
               lambda: ransomware_ataque(0.1, 0), timeout=30)
    ransomware_reverter()
    time.sleep(5)

for i in (3, 4):
    run_trial("ransomware", f"R{i}", "exatamente no limiar minimo (3 arquivos, intervalo 0.5s)",
               "intervalo=0.5s, maxfiles=3", "100011", True,
               lambda: ransomware_ataque(0.5, 3), timeout=30)
    ransomware_reverter()
    time.sleep(5)

run_trial("ransomware", "R5", "abaixo do limiar (2 arquivos, intervalo 0.5s)",
           "intervalo=0.5s, maxfiles=2", "100011", False,
           lambda: ransomware_ataque(0.5, 2), timeout=30)
ransomware_reverter()
time.sleep(5)

run_trial("ransomware", "R6", "evasao lenta (3 arquivos, intervalo 70s > timeframe 60s)",
           "intervalo=70s, maxfiles=3", "100011", False,
           lambda: ransomware_ataque(70, 3), timeout=90)
ransomware_reverter()
time.sleep(5)

print("\n=== GRUPO PHISHING (5 testes) ===")

for i in (1, 2):
    def rajada():
        for j in range(3):
            phishing_email(f"Rajada teste S9b {i}-{j}", "echo 'rajada de phishing'")
    run_trial("phishing", f"P{i}", "rajada de 3 e-mails quase simultaneos",
               "3 envios consecutivos sem pausa", "100020", True, rajada, timeout=30)
    time.sleep(10)

for i in (3, 4):
    corpo_grande = "python3 -c \"print('conteudo de phishing simulado. ' * 2000)\""
    run_trial("phishing", f"P{i}", "e-mail com corpo grande (~50KB)",
               "corpo ~50KB", "100020", True,
               lambda: phishing_email(f"Corpo grande S9b {i}", corpo_grande), timeout=30)
    time.sleep(10)

def phishing_concorrente():
    phishing_email("Concorrente S9b", "echo 'phishing concorrente'")
    sh(f'docker exec {ALVO} bash -c "echo \'edicao concorrente\' >> /root/dados_empresa/relatorio.txt"')

run_trial("phishing", "P5", "phishing concorrente com atividade benigna simultanea",
           "email + edicao de arquivo quase ao mesmo tempo", "100020", True,
           phishing_concorrente, timeout=30)
time.sleep(10)

print("\n=== GRUPO BENIGNO / ESTRESSE DE FALSO POSITIVO (4 testes) ===")

for i in (1, 2):
    def duas_edicoes(i=i):
        sh(f'docker exec {ALVO} bash -c "echo \'edicao A {i}\' >> /root/dados_empresa/relatorio.txt"')
        time.sleep(30)
        sh(f'docker exec {ALVO} bash -c "echo \'edicao B {i}\' >> /root/dados_empresa/notas.txt"')
    run_trial("benigno", f"B{i}", "duas edicoes de arquivos diferentes espacadas 30s",
               "2 eventos dentro da janela de 60s, abaixo do limiar de 3", "100011", False,
               duas_edicoes, timeout=40)
    time.sleep(10)

def renomear():
    sh(f'docker exec {ALVO} bash -c "mv /root/dados_empresa/relatorio.txt /root/dados_empresa/relatorio_renomeado.txt 2>/dev/null || true"')
run_trial("benigno", "B3", "renomear um unico arquivo sem alterar conteudo",
           "mv isolado", "100011", False, renomear, timeout=30)
sh(f'docker exec {ALVO} bash -c "mv /root/dados_empresa/relatorio_renomeado.txt /root/dados_empresa/relatorio.txt 2>/dev/null || true"')
time.sleep(10)

def copiar():
    sh(f'docker exec {ALVO} bash -c "cp /root/dados_empresa/relatorio.txt /root/dados_empresa/relatorio_copia.txt"')
run_trial("benigno", "B4", "copiar/duplicar um arquivo",
           "cp isolado (arquivo novo)", "100011", False, copiar, timeout=30)
sh(f'docker exec {ALVO} bash -c "rm -f /root/dados_empresa/relatorio_copia.txt"')

with open(OUT_CSV, "w", newline="") as f:
    campos = ["grupo", "trial", "descricao", "condicao", "regra", "esperado_detectar",
              "detectado", "tempo_resposta_s", "conforme_esperado"]
    w = csv.DictWriter(f, fieldnames=campos)
    w.writeheader()
    w.writerows(rows)

print(f"\n>> CSV salvo em: {OUT_CSV}")
divergencias = [r for r in rows if not r["conforme_esperado"]]
print(f">> {len(rows)} testes rodados, {len(divergencias)} divergiram do esperado.")
if divergencias:
    for d in divergencias:
        print(f"   - {d['grupo']}/{d['trial']}: {d['descricao']} -> detectado={d['detectado']} (esperado={d['esperado_detectar']})")
