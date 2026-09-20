#!/usr/bin/env python3
"""
API de scoring do Isolation Forest - recebe features de um evento FIM
e retorna o score de anomalia, para uso pela integracao do Wazuh.

TCC II - Semana 4
"""
from flask import Flask, request, jsonify
import joblib
import os

app = Flask(__name__)

MODELO_PATH = os.environ.get("MODELO_PATH", "/app/isolation_forest_fim.joblib")
modelo = joblib.load(MODELO_PATH)

FEATURES = ["size_after", "delta_size", "segundos_desde_anterior", "event_code"]


@app.route("/health", methods=["GET"])
def health():
    return jsonify({"status": "ok"})


@app.route("/score", methods=["POST"])
def score():
    data = request.get_json(force=True)

    try:
        X = [[
            float(data.get("size_after", 0)),
            float(data.get("delta_size", 0)),
            float(data.get("segundos_desde_anterior", 0)),
            float(data.get("event_code", -1)),
        ]]
    except (TypeError, ValueError) as e:
        return jsonify({"error": f"features invalidas: {e}"}), 400

    anomaly_score = float(modelo.decision_function(X)[0])
    prediction = int(modelo.predict(X)[0])  # -1 = anomalia, 1 = normal

    return jsonify({
        "anomaly_score": anomaly_score,
        "prediction": prediction,
        "is_anomaly": prediction == -1,
    })


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)
