# 🔒 Privacy-First LLM Gateway

An intelligent reverse proxy that sits between your application and any LLM API, automatically detecting and redacting PII (Personally Identifiable Information) before prompts reach the model — and reconstructing it in responses.

## Architecture

```
Client App ──▶ FastAPI Proxy ──▶ PII Detection Engine ──▶ Token Vault ──▶ LLM Provider
                    │              (Ensemble of 4)           │
                    │              ├─ Regex Patterns          │
                    │              ├─ spaCy NER               │
                    │              ├─ MS Presidio             │
                    │              └─ Transformer             │
                    │                                         │
                    ├── Policy Engine (YAML) ◀────────────────┘
                    └── Audit Logger (SQLite)
```

## Features

- **Drop-in replacement** — Mirrors OpenAI's `/v1/chat/completions` endpoint. Switch your base URL and you're protected.
- **Ensemble PII detection** — Four independent detection strategies with configurable voting/confidence thresholds.
- **Reversible tokenization** — PII is replaced with deterministic tokens (`[EMAIL_0]`, `[PERSON_1]`) and reconstructed in LLM responses.
- **Streaming SSE support** — Handles `stream=true` with sentence-level buffering and minimal added latency.
- **Policy engine** — YAML-based per-org/per-user rules for PII types, confidence thresholds, allowed providers, and rate limits.
- **Audit trail** — Structured compliance logging (what was detected, which strategy, confidence scores) without storing raw PII.
- **Benchmarking framework** — Evaluate detection strategies on precision, recall, F1, latency (p50/p95/p99), and throughput.

## Quick Start

### Prerequisites

- Python 3.10+
- Docker & Docker Compose (optional, for containerized deployment)

### Local Development

```bash
# Clone and setup
git clone https://github.com/anish41338/Privacy-First-LLM-Gateway-.git
cd Privacy-First-LLM-Gateway-

# Create virtual environment
python -m venv venv
source venv/bin/activate  # Windows: venv\Scripts\activate

# Install dependencies
pip install -r requirements.txt

# Copy environment config
cp .env.example .env
# Edit .env with your LLM API keys

# Run the gateway
uvicorn src.api.main:app --reload --port 8000
```

### Docker

```bash
docker compose up --build
```

### Usage

Point your OpenAI client to the gateway:

```python
from openai import OpenAI

client = OpenAI(
    base_url="http://localhost:8000/v1",
    api_key="your-real-openai-key"
)

# PII in the prompt is automatically redacted before reaching OpenAI
response = client.chat.completions.create(
    model="gpt-4",
    messages=[{
        "role": "user",
        "content": "Summarize the medical records for John Smith, SSN 123-45-6789, email john@example.com"
    }]
)
# PII is reconstructed in the response
print(response.choices[0].message.content)
```

## Project Structure

```
├── src/
│   ├── api/              # FastAPI application and route handlers
│   │   ├── main.py       # App entrypoint and lifespan
│   │   ├── routes.py     # /v1/chat/completions proxy endpoint
│   │   └── schemas.py    # Pydantic request/response models
│   ├── core/
│   │   ├── detectors/    # PII detection strategies
│   │   │   ├── base.py       # Abstract detector interface
│   │   │   ├── regex.py      # Pattern-based detection
│   │   │   ├── spacy_ner.py  # spaCy named entity recognition
│   │   │   ├── presidio.py   # Microsoft Presidio integration
│   │   │   ├── transformer.py # HuggingFace token classifier
│   │   │   └── ensemble.py   # Multi-strategy voting/aggregation
│   │   ├── vault/
│   │   │   └── token_vault.py # Reversible PII ↔ token mapping
│   │   ├── policy/
│   │   │   └── engine.py     # YAML policy loader and enforcer
│   │   └── audit/
│   │       └── logger.py     # Structured compliance audit logging
│   ├── middleware/
│   │   └── interceptor.py    # Request/response PII processing pipeline
│   └── utils/
│       ├── config.py         # Environment and settings management
│       └── streaming.py      # SSE chunk processing utilities
├── tests/
│   ├── unit/             # Unit tests per module
│   ├── integration/      # End-to-end proxy tests
│   └── fixtures/         # Test data and mock responses
├── benchmarks/
│   ├── datasets/         # Labeled PII datasets for evaluation
│   ├── reports/          # Generated benchmark reports
│   ├── runner.py         # Benchmark execution harness
│   └── metrics.py        # Precision, recall, F1, latency calculators
├── dashboard/            # React monitoring dashboard (Phase 6)
├── configs/
│   └── default_policy.yaml  # Default PII redaction policy
├── docker-compose.yml
├── Dockerfile
├── requirements.txt
└── .env.example
```

## Benchmarking

```bash
# Run full benchmark suite
python -m benchmarks.runner --strategies all --dataset benchmarks/datasets/pii_benchmark.jsonl

# Run specific strategy
python -m benchmarks.runner --strategies regex,presidio --output benchmarks/reports/
```

## Configuration

See `configs/default_policy.yaml` for policy options:

```yaml
detection:
  strategies: [regex, spacy, presidio, transformer]
  ensemble_method: weighted_vote  # majority_vote | weighted_vote | any
  confidence_threshold: 0.7

redaction:
  pii_types:
    email: redact
    phone: redact
    ssn: redact
    person_name: redact
    credit_card: redact
    ip_address: mask  # partial redaction
```

## Tech Stack

- **Python 3.10+** / **FastAPI** — async proxy server
- **spaCy** — NLP-based named entity recognition
- **Microsoft Presidio** — production PII detection engine
- **HuggingFace Transformers** — token classification model
- **SQLite** — audit trail storage
- **Docker** — containerized deployment
- **pytest** — testing framework
- **matplotlib / plotly** — benchmark visualizations

## License

MIT

## Author

Anish — Final Year B.Tech, Computer Science
