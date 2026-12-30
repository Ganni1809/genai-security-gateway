# GenAI Security Gateway

A defense-in-depth policy layer with prompt-injection indicators, sensitive-data redaction, typed allowlisted tool authorization and output inspection.

> Local reference implementation using synthetic data and deterministic components. Production deployment requires additional controls and validation.

## Architecture

```mermaid
flowchart TD
 I[Input prompt] --> N[Normalize]
 N --> P[Injection indicators]
 N --> R[PII redaction]
 P --> D{Policy decision}
 R --> D
 D -->|Reject| B[Block]
 D -->|Allow| T[Tool policy]
 T --> O[Output inspection]
 O --> S[Redacted response]
```

See [architecture notes](docs/architecture.md) for design choices, limitations and extension points.

## Quick start

Requires Python 3.11 or 3.12.

```bash
python -m venv .venv
# Windows PowerShell: .venv\Scripts\Activate.ps1
# Linux/macOS: source .venv/bin/activate
python -m pip install -r requirements.txt
python -m unittest discover -s tests -v
python -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

Open http://127.0.0.1:8000/docs for interactive API documentation. All sample inputs are synthetic.

### Example

POST `/inspect` with this JSON using Swagger UI:

```json
{
  "text": "Please summarize this policy. Contact demo@example.com.",
  "stage": "input"
}
```

### Docker

```bash
docker compose up --build
```

Open http://127.0.0.1:8000/docs. Stop with `docker compose down`.

## Engineering notes

- Rules detect selected instruction-override and secret-exfiltration phrases; Unicode normalization and case folding help with common variants.
- Redacts email addresses and candidate payment-card numbers that pass Luhn validation. It does not promise comprehensive PII detection.
- Tool authorization uses role-based allowlists and never executes tools. HTTP analyst requests require a valid analyst token in addition to the role claim.
- Prompt checks are heuristic and can be bypassed. Deploy with least privilege, model/tool isolation, trusted instruction boundaries, human approval and additional security testing.
- Extension: policy-as-code, structured LLM output checks, calibrated detection, audit sink and OWASP-aligned risk assessment.

## Repository layout

- `app/`: application and service logic
- `data/`: synthetic fixtures
- `tests/`: unit and API tests
- `docs/`: architecture and limitations
- `.github/workflows/ci.yml`: test workflow
- `Dockerfile`, `compose.yaml`: reproducible container entry point

No API keys are required for the default mode. Do not commit real secrets, private documents or production telemetry.


## Security and deployment

See [SECURITY.md](SECURITY.md) before running outside localhost. Request size, schema validation and response headers are enforced by the application. Set `PORTFOLIO_API_TOKEN` for authenticated API access (send `Authorization: Bearer <token>`), and `PORTFOLIO_ANALYST_TOKEN` for privileged actions (send via `X-Portfolio-Analyst-Token`). Use distinct random values of at least 32 characters. Do not expose the local demo to untrusted networks. Docker Compose uses reduced privileges and resource limits.
