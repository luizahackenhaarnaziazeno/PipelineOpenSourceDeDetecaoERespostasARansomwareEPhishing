FROM python:3.11-slim

WORKDIR /app

RUN pip install --no-cache-dir flask scikit-learn joblib

COPY score_api.py /app/score_api.py
COPY isolation_forest_fim.joblib /app/isolation_forest_fim.joblib

EXPOSE 5000

CMD ["python3", "score_api.py"]
