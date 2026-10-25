# Cybersecurity Risk Prediction - container image (CPU only, pip-based).
# Build:  docker compose build        Run the dashboard:  docker compose up dashboard
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

# XGBoost needs the OpenMP runtime, which the slim image does not include.
RUN apt-get update \
    && apt-get install -y --no-install-recommends libgomp1 \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY requirements.txt .
RUN pip install -r requirements.txt

COPY environment.yml ./
COPY config ./config
COPY src ./src
COPY app ./app
COPY tests ./tests
COPY .streamlit ./.streamlit

# Run as a normal user; data/ and artifacts/ are mounted from the host.
RUN useradd --create-home --uid 1000 appuser \
    && mkdir -p data/raw data/interim data/processed data/synthetic artifacts \
    && chown -R appuser:appuser /app
USER appuser

EXPOSE 8501
HEALTHCHECK --interval=30s --timeout=5s --start-period=30s \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8501/_stcore/health')"
CMD ["streamlit", "run", "app/streamlit_app.py", "--server.port", "8501", "--server.address", "0.0.0.0"]
