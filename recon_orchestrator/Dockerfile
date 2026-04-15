FROM python:3.11-slim

WORKDIR /app

# Install Docker CLI for container management and curl for healthcheck
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y \
    docker.io \
    curl \
    && rm -rf /var/lib/apt/lists/*

# Install Python dependencies
COPY recon_orchestrator/requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Shared policy (scope / rate helpers)
COPY redamon_policy ./redamon_policy

# Copy application code
COPY recon_orchestrator/*.py .

ENV PYTHONPATH=/app

# Run the FastAPI application
CMD ["uvicorn", "api:app", "--host", "0.0.0.0", "--port", "8010"]
