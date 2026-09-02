FROM python:3.11-slim

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY merkle_log ./merkle_log
COPY auditor ./auditor
COPY demo.py ./
COPY demo_splitview.py ./

ENV MERKLE_DB=/data/audit.db \
    MERKLE_KEY=/data/signer.key
VOLUME /data
EXPOSE 8000

HEALTHCHECK --interval=10s --timeout=3s --retries=5 \
    CMD python -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://localhost:8000/health').status==200 else 1)"

CMD ["uvicorn", "--factory", "merkle_log.api:build_default_app", "--host", "0.0.0.0", "--port", "8000"]
