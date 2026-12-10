#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Compara o desempenho de detecção com apenas as regras do Wazuh (MITRE ATT&CK
T1486/T1566) versus Wazuh + Isolation Forest, sobre o mesmo conjunto de testes.
Isola a contribuição real do Isolation Forest na taxa de detecção.

Uso:
    python compare_wazuh_vs_isolationforest.py --testes testes.csv --model isolation_forest_model.pkl --out comparativo.csv
"""
import argparse
import pandas as pd
import joblib
import time

FEATURES = [
    "size_after",
    "delta_size",
    "segundos_desde_anterior",
    "event_code",
]


def detectado_por_regras(row):
    # Regra de correlação: alerta do Wazuh baseado em T1486/T1566 já disparado no log
    return bool(row.get("alerta_regra_wazuh", False))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--testes", required=True, help="CSV com os eventos de teste (mesmos da Bateria 1/2)")
    ap.add_argument("--model", required=True, help="Modelo Isolation Forest treinado (.pkl)")
    ap.add_argument("--out", default="comparativo.csv")
    args = ap.parse_args()

    df = pd.read_csv(args.testes)
    modelo = joblib.load(args.model)

    scores = modelo.decision_function(df[FEATURES])
    previsao_if = modelo.predict(df[FEATURES])  # -1 = anomalia, 1 = normal
    amostra_if = df[FEATURES].iloc[[0]]
    modelo.predict(amostra_if)
    inicio_if = time.perf_counter()
    repeticoes_if = 100
    for _ in range(repeticoes_if):
        modelo.predict(amostra_if)
    fim_if = time.perf_counter()
    tempo_if_ms = (fim_if - inicio_if) * 1000.0 / repeticoes_if

    resultados = []
    for i, row in df.iterrows():
        so_regras = detectado_por_regras(row)
        so_if = previsao_if[i] == -1
        combinado = so_regras or so_if

        resultados.append({
            "trial": row.get("trial", i),
            "cenario": row.get("cenario", ""),
            "esperado_ataque": row.get("esperado_ataque", ""),
            "detectado_so_wazuh": so_regras,
            "detectado_so_isolation_forest": so_if,
            "detectado_wazuh_mais_if": combinado,
            "anomaly_score": round(float(scores[i]), 4),
            "Wazuh_tempo_resposta_ms": (
                float(row["tempo_resposta_s"]) * 1000
                if pd.notna(row.get("tempo_resposta_s", None))
                else ""
            ),
            "Isolation_Forest_tempo_inferencia_ms": round(tempo_if_ms, 6),
        })

    out_df = pd.DataFrame(resultados)
    out_df.to_csv(args.out, index=False)

    total = len(out_df)
    casos_ataque = out_df[out_df["esperado_ataque"] == True]
    taxa_regras = casos_ataque["detectado_so_wazuh"].mean() * 100
    taxa_if = casos_ataque["detectado_so_isolation_forest"].mean() * 100
    taxa_combinado = casos_ataque["detectado_wazuh_mais_if"].mean() * 100
    ganho = taxa_combinado - taxa_regras
    casos_negativos = out_df[out_df["esperado_ataque"] == False]
    falso_positivo_if = casos_negativos["detectado_so_isolation_forest"].mean() * 100

    print(f">> {total} casos avaliados")
    print(f">> Casos positivos esperados:                    {len(casos_ataque)}")
    print(f">> Recall só com regras Wazuh:                  {taxa_regras:.1f}%")
    print(f">> Recall só com Isolation Forest:               {taxa_if:.1f}%")
    print(f">> Recall com Wazuh + Isolation Forest:          {taxa_combinado:.1f}%")
    print(f">> Falsos positivos do Isolation Forest:          {falso_positivo_if:.1f}%")
    print(f">> Ganho atribuível ao Isolation Forest:          +{ganho:.1f} pontos percentuais")
    print(f">> Resultado salvo em: {args.out}")


if __name__ == "__main__":
    main()