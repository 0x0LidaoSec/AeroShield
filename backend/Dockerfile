FROM python:3.12-slim

LABEL maintainer="UNDERTAKER — CNISAI/AVSEC 2026"
LABEL project="AeroShield"

# Install nmap (required by python-nmap) and networking tools
RUN apt-get update && \
    apt-get install -y --no-install-recommends \
        nmap \
        iputils-ping \
        curl \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Install Python dependencies
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy application code
COPY . .

EXPOSE 8000

# Run with hot-reload for development
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", "--reload"]
