#!/usr/bin/env python3
"""
Extrai eventos de FIM (File Integrity Monitoring) do Wazuh Indexer
e monta um dataset tabular para treino do Isolation Forest.

TCC II - Semana 3
"""
import requests
import pandas as pd
import urllib3
import sys

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

INDEXER_URL = "https://localhost:9200"
INDEX_PATTERN = "wazuh-alerts-4.x-*"
AUTH = ("admin", "SecretPassword")


def buscar_eventos_fim():
    """Consulta o indexer por eventos de FIM em /root/dados_empresa."""
    query = {
        "size": 1000,
        "sort": [{"@timestamp": {"order": "asc"}}],
        "query": {
            "bool": {
                "must": [
                    {"match": {"agent.name": "container-alvo"}},
                    {"wildcard": {"syscheck.path": "*dados_empresa*"}}
                ]
            }
        }
    }

    resp = requests.post(
        f"{INDEXER_URL}/{INDEX_PATTERN}/_search",
        auth=AUTH, verify=False, json=query,
        headers={"Content-Type": "application/json"}
    )

    if resp.status_code != 200:
        print(f"ERRO na consulta: {resp.status_code}")
        print(resp.text)
        sys.exit(1)

    hits = resp.json()["hits"]["hits"]
    print(f"Total de eventos FIM encontrados: {len(hits)}")
    return hits


def montar_dataset(hits):
    """Extrai as features de cada evento e monta um DataFrame."""
    linhas = []
    for h in hits:
        src = h["_source"]
        syscheck = src.get("syscheck", {})

        linhas.append({
            "timestamp": src.get("@timestamp"),
            "path": syscheck.get("path", ""),
            "event": syscheck.get("event", ""),
            "size_after": syscheck.get("size_after", 0) or 0,
            "size_before": syscheck.get("size_before", 0) or 0,
        })

    df = pd.DataFrame(linhas)
    if df.empty:
        print("Nenhum evento encontrado. Verifique se o dataset foi gerado corretamente.")
        sys.exit(1)

    df["timestamp"] = pd.to_datetime(df["timestamp"])
    df = df.sort_values("timestamp").reset_index(drop=True)

    # Feature: diferença de tamanho (aproxima "quanto o arquivo mudou")
    df["size_after"] = pd.to_numeric(df["size_after"], errors="coerce").fillna(0)
    df["size_before"] = pd.to_numeric(df["size_before"], errors="coerce").fillna(0)
    df["delta_size"] = (df["size_after"] - df["size_before"]).abs()

    # Feature: segundos desde o evento anterior (a mais importante para detectar rajadas)
    # Gaps grandes (>5min) indicam sessoes de teste diferentes, nao uso continuo real --
    # tratamos como inicio de nova sessao (0) em vez de carregar o gap bruto como outlier artificial.
    bruto = df["timestamp"].diff().dt.total_seconds().fillna(0)
    LIMIAR_NOVA_SESSAO = 300
    df["segundos_desde_anterior"] = bruto.where(bruto <= LIMIAR_NOVA_SESSAO, 0)

    # Feature: tipo de evento, codificado numericamente
    mapa_evento = {"added": 0, "modified": 1, "deleted": 2}
    df["event_code"] = df["event"].map(mapa_evento).fillna(-1)

    return df


if __name__ == "__main__":
    hits = buscar_eventos_fim()
    df = montar_dataset(hits)

    print("\nAmostra do dataset:")
    print(df[["timestamp", "path", "event", "size_after", "delta_size", "segundos_desde_anterior"]].head(10))

    saida = "dataset_fim.csv"
    df.to_csv(saida, index=False)
    print(f"\nDataset salvo em: {saida} ({len(df)} linhas)")
