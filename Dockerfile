FROM python:3.11-slim AS base

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_NO_CACHE_DIR=1 \
    DEBIAN_FRONTEND=noninteractive

WORKDIR /app

# Install system utilities and build tools
RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    curl \
    git \
    && rm -rf /var/lib/apt/lists/*

# Install dependencies
COPY backend/requirements.txt backend_reqs.txt
COPY frontend/requirements.txt frontend_reqs.txt

RUN pip install --upgrade pip && \
    pip install -r backend_reqs.txt && \
    pip install -r frontend_reqs.txt

# Copy repository and install CLI package
COPY . .
RUN pip install -e .

# Ensure storage directories
RUN mkdir -p /app/data/chromadb

EXPOSE 8000 8501

# Start script
RUN printf '#!/usr/bin/env bash\n\
set -e\n\
echo "🚀 Starting Nexus-SRE Backend (:8000)..."\n\
uvicorn backend.app.main:app --host 0.0.0.0 --port 8000 &\n\
echo "🛡️ Starting Nexus-SRE Frontend (:8501)..."\n\
streamlit run frontend/app.py --server.port 8501 --server.address 0.0.0.0 &\n\
wait -n\n' > /app/entrypoint.sh && chmod +x /app/entrypoint.sh

CMD ["/app/entrypoint.sh"]
