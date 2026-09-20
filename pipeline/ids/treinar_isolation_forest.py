#!/usr/bin/env python3
"""
Treina um modelo Isolation Forest preliminar sobre o dataset de
eventos FIM reais extraidos do Wazuh.

TCC II - Semana 3
"""
import pandas as pd
from sklearn.ensemble import IsolationForest
import joblib

DATASET = "dataset_fim.csv"
MODELO_SAIDA = "isolation_forest_fim.joblib"

FEATURES = ["size_after", "delta_size", "segundos_desde_anterior", "event_code"]


def carregar_dataset():
    df = pd.read_csv(DATASET)
    print(f"Dataset carregado: {len(df)} eventos, {len(df.columns)} colunas")
    return df


def treinar_modelo(df):
    X = df[FEATURES]

    modelo = IsolationForest(
        n_estimators=100,
        contamination=0.05,
        random_state=42,
    )
    modelo.fit(X)

    # anomaly_score: quanto mais negativo, mais anomalo o ponto e considerado pelo modelo
    df["anomaly_score"] = modelo.decision_function(X)
    # predicao: -1 = anomalia, 1 = normal
    df["predicao"] = modelo.predict(X)

    return modelo, df


if __name__ == "__main__":
    df = carregar_dataset()
    modelo, df_resultado = treinar_modelo(df)

    n_anomalias = (df_resultado["predicao"] == -1).sum()
    print(f"\nEventos classificados como anomalia: {n_anomalias} de {len(df_resultado)}")

    print("\nOs 5 eventos mais anomalos segundo o modelo:")
    colunas_exibir = ["timestamp", "path", "event", "delta_size", "segundos_desde_anterior", "anomaly_score"]
    print(df_resultado.sort_values("anomaly_score").head(5)[colunas_exibir].to_string(index=False))

    joblib.dump(modelo, MODELO_SAIDA)
    print(f"\nModelo salvo em: {MODELO_SAIDA}")
