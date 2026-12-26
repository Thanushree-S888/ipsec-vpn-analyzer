# Build the dashboard, then serve it together with the API from one container.
FROM node:22-slim AS web
WORKDIR /web
COPY frontend/package*.json ./
RUN npm ci
COPY frontend/ ./
RUN npm run build

FROM python:3.12-slim
RUN apt-get update && apt-get install -y --no-install-recommends libpcap0.8 libgomp1 && rm -rf /var/lib/apt/lists/*
RUN useradd -m -u 1000 user
WORKDIR /app
COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt
COPY --chown=user:user . .
COPY --from=web --chown=user:user /web/out ./frontend/out
ENV PORT=7860 PRODUCTION=1 HOSTED_MODE=1 MAX_UPLOAD_MB=10 IPSEC_STORAGE_DIR=/tmp/analyses PYTHONUNBUFFERED=1
USER user
EXPOSE 7860
CMD ["sh", "-c", "uvicorn backend.main:app --host 0.0.0.0 --port ${PORT:-7860} --proxy-headers --forwarded-allow-ips='*'"]
