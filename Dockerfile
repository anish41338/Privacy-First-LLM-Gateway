FROM python:3.11-slim

WORKDIR /app

# System dependencies for spaCy and Presidio
RUN apt-get update && \
    apt-get install -y --no-install-recommends gcc g++ && \
    rm -rf /var/lib/apt/lists/*

# Install Python dependencies
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Download spaCy model (Phase 2)
# RUN python -m spacy download en_core_web_lg

COPY . .

# Create data directory for audit logs
RUN mkdir -p /app/data

EXPOSE 8000

CMD ["uvicorn", "src.api.main:app", "--host", "0.0.0.0", "--port", "8000"]
