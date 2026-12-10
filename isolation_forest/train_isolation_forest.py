#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Treina o modelo Isolation Forest sobre logs de operação normal do Wazuh.

Uso:
    python train_isolation_forest.py --logs wazuh_logs.csv --window-days 30 --out model.pkl

--window-days   quantos dias de histórico (mais recentes) usar para o treino.
                 Por padrão usa todo o histórico disponível no arquivo de logs.
--exclude-attacks  caminho opcional para um CSV com períodos já confirmados como
                 ataque (colunas: inicio, fim). Esses intervalos são removidos
                 do conjunto de treino, garantindo que o modelo aprenda só
                 comportamento benigno — consistente com a metodologia do
                 Capítulo 2 (treinamento exclusivo com logs de operação normal).
"""
import argparse
import pandas as pd
from sklearn.ensemble import IsolationForest
import joblib

FEATURES = [
    "size_after",
    "delta_size",
    "segundos_desde_anterior",
    "event_code",
]


def carregar_logs(path, window_days):
    df = pd.read_csv(path, parse_dates=["timestamp"])
    if window_days:
        limite = df["timestamp"].max() - pd.Timedelta(days=window_days)
        df = df[df["timestamp"] >= limite]
    return df


def remover_periodos_de_ataque(df, path_exclusao):
    if not path_exclusao:
        return df
    periodos = pd.read_csv(path_exclusao, parse_dates=["inicio", "fim"])
    mascara = pd.Series(True, index=df.index)
    for _, row in periodos.iterrows():
        dentro = (df["timestamp"] >= row["inicio"]) & (df["timestamp"] <= row["fim"])
        mascara &= ~dentro
    removidos = (~mascara).sum()
    print(f">> Removendo {removidos} eventos dentro de períodos de ataque conhecidos")
    return df[mascara]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--logs", required=True, help="CSV de eventos do Wazuh")
    ap.add_argument("--window-days", type=int, default=None,
                     help="Janela de dias de histórico usada para o treino (padrão: tudo)")
    ap.add_argument("--exclude-attacks", default=None,
                     help="CSV opcional com períodos de ataque a excluir do treino")
    ap.add_argument("--out", default="isolation_forest_model.pkl")
    ap.add_argument("--contamination", type=float, default=0.10)
    args = ap.parse_args()

    df = carregar_logs(args.logs, args.window_days)
    df = remover_periodos_de_ataque(df, args.exclude_attacks)

    print(f">> Treinando com {len(df)} eventos (janela: {args.window_days or 'completa'} dias)")

    modelo = IsolationForest(
        n_estimators=200,
        contamination=args.contamination,
        random_state=42,
    )
    modelo.fit(df[FEATURES])

    joblib.dump(modelo, args.out)
    print(f">> Modelo salvo em: {args.out}")


if __name__ == "__main__":
    main()