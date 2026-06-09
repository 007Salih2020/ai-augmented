# AI-Augmented Phishing & SOC Triage Assistant

## Executive Summary
This repository is a runnable MVP for analyst-assist triage across two workflows:

- suspicious email and phishing submissions
- security findings exports from tools such as GitHub Advanced Security, Defender, and IaC scanners

The backend is FastAPI plus SQLAlchemy, the frontend is `ui.py` on Streamlit, and the AI path is wired for Azure OpenAI with a local heuristic fallback so the app still runs before cloud credentials are added.

## Business Value
- Reduces analyst toil by turning raw submissions into structured reports.
- Preserves human approval and auditability instead of automating containment.
- Demonstrates Azure-ready engineering patterns without hard-coding tenant secrets.
- Keeps the MVP deployable locally, in Docker, and later in Azure Container Apps.

## Architecture Overview
```text
                   +------------------------------+
                   |          Streamlit UI        |
                   |            ui.py             |
                   +---------------+--------------+
                                   |
                                   v
                   +------------------------------+
                   |         FastAPI API          |
                   |  /email-triage /findings     |
                   +---------------+--------------+
                                   |
            +----------------------+----------------------+
            |                                             |
            v                                             v
+-------------------------+              +-------------------------------+
| Email / EML Processing  |              | Findings Normalization        |
| parser + header auth    |              | CSV / JSON / SARIF adapters   |
+------------+------------+              +---------------+---------------+
             |                                               |
             v                                               v
+-------------------------+              +-------------------------------+
| Redaction + Prompt      |              | Redaction + Prompt Guard      |
| Guardrails              |              |                               |
+------------+------------+              +---------------+---------------+
             |                                               |
             v                                               v
+-------------------------+              +-------------------------------+
| Azure OpenAI JSON       |              | Azure OpenAI JSON             |
| triage or local fallback|              | triage or local fallback      |
+------------+------------+              +---------------+---------------+
             |                                               |
             +----------------------+------------------------+
                                    |
                                    v
                   +------------------------------+
                   | SQLite / PostgreSQL-ready DB |
                   | reports + findings + audit   |
                   +------------------------------+
```

## Data Flow
### Module A: Email Phishing Triage
1. Analyst pastes raw email, uploads `.eml`, or submits a Graph message ID.
2. The backend parses headers, body, URLs, and `Authentication-Results`.
3. Sensitive text is scrubbed before model use.
4. Prompts wrap untrusted content so it cannot act as instructions.
5. Azure OpenAI returns structured JSON, or a local heuristic is used if cloud config is absent.
6. A persisted report is returned to the UI and saved for later review.

### Module B: Security Findings Triage
1. Analyst uploads CSV or JSON findings export.
2. Findings are normalized to a common schema.
3. Raw payloads are redacted and bounded as untrusted evidence.
4. Azure OpenAI or the local fallback creates a triage summary, priority, remediation steps, and draft ticket text.
5. Records and reports are written to the database and shown in the UI.

## Why Streamlit And Not LangChain
LangChain is not necessary for this MVP. The workflows are deterministic request-response triage flows, not multi-agent orchestration. Direct FastAPI services plus an Azure OpenAI client are:

- easier to audit
- easier to debug
- lighter to deploy
- simpler to secure in a compliance-sensitive environment

LangChain becomes useful later if you add:

- retrieval across historical incidents or knowledge bases
- agentic tool use across multiple security systems
- workflow memory and multi-step branching

For the current scope, it adds abstraction without solving a real bottleneck.

## Local Setup
### Prerequisites
- Python 3.11+
- A virtual environment
- Optional Azure OpenAI and Microsoft Graph credentials

### Setup Commands
```bash
python -m venv venv
source venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
```

The app also accepts your Azure-style aliases such as `DEPLOYMENT_NAME_CHAT` and `AZURE_API_VERSION`. If your env file is not named `.env`, start with `ENV_FILE=your-file-name ./start.sh`.

### Run Commands
One-click local start:

```bash
chmod +x start.sh
./start.sh
```

Manual start:

```bash
source venv/bin/activate
uvicorn app.main:app --reload --host 0.0.0.0 --port 8000
python -m streamlit run ui.py
```

### Test Commands
```bash
pytest app/tests
```

## Environment Variables
| Variable | Purpose |
|---|---|
| `APP_ENV` | Environment label |
| `LOG_LEVEL` | API log verbosity |
| `DATABASE_URL` | SQLite by default, PostgreSQL-ready later |
| `API_HOST` | API bind host |
| `API_PORT` | API bind port |
| `AZURE_OPENAI_ENDPOINT` | Azure OpenAI resource endpoint |
| `AZURE_OPENAI_API_KEY` | Local-dev API key auth |
| `AZURE_OPENAI_API_VERSION` | Azure OpenAI API version |
| `AZURE_OPENAI_CHAT_DEPLOYMENT` | Chat deployment name |
| `AZURE_OPENAI_VISION_DEPLOYMENT` | Vision deployment name |
| `DEPLOYMENT_NAME_CHAT` | Supported alias for chat deployment |
| `DEPLOYMENT_NAME_REASONING` | Supported alias for reasoning deployment |
| `AZURE_API_VERSION` | Supported alias for Azure OpenAI API version |
| `ENV_FILE` | Optional env file path used by `start.sh` and config loading |
| `GRAPH_BASE_URL` | Microsoft Graph base URL |
| `GRAPH_ACCESS_TOKEN` | Local-dev Graph bearer token |
| `ENABLE_VISION_ANALYSIS` | Enable screenshot-based model analysis |
| `ENABLE_BROWSER_ANALYSIS` | Enable URL observation path |
| `BROWSER_ANALYSIS_MODE` | `stub` locally, isolated worker later |
| `SCREENSHOT_OUTPUT_DIR` | Browser screenshot output path |
| `SECRET_REDACTION_ENABLED` | Redact secrets before model calls |
| `SAVE_RAW_UPLOADS` | Persist uploads for investigations |
| `MAX_UPLOAD_MB` | Upload guardrail |
| `REQUEST_TIMEOUT_SECONDS` | HTTP timeout |
| `STREAMLIT_BACKEND_URL` | UI-to-API base URL |

## API Usage Examples
### Health
```bash
curl http://127.0.0.1:8000/health
```

### Pasted Email
```bash
curl -X POST http://127.0.0.1:8000/api/v1/email-triage/paste \
  -H "Content-Type: application/json" \
  -d @- <<'JSON'
{
  "raw_email": "From: alerts@example.com\nSubject: Verify now\n\nClick https://example.test",
  "analyze_urls": false
}
JSON
```

### Findings Upload
```bash
curl -X POST http://127.0.0.1:8000/api/v1/findings-triage/upload \
  -F "file=@app/sample_data/sample_findings.csv"
```

## Security Notes
- AI output is advisory only and must be reviewed by an analyst.
- The app redacts likely secrets before model calls.
- Prompt guardrails remove obvious instruction-injection attempts.
- Audit logs capture actions and correlation IDs.
- URL analysis is abstracted; the default mode is a safe stub with no interactive browsing.
- Managed identity is preferred in Azure; API keys and bearer tokens are for local development only.

## Threat Model Notes
- Threat: Prompt injection inside raw email or findings exports.
  Mitigation: redaction plus bounded untrusted-content wrapper.
- Threat: Oversharing secrets to the model.
  Mitigation: regex redaction and metadata-focused logging.
- Threat: Unsafe analyst browsing of extracted URLs.
  Mitigation: isolated browser worker design and passive screenshot pattern.
- Threat: Over-automation of incident response.
  Mitigation: no auto-close, no automatic blocking, explicit human-in-the-loop posture.

## Compliance Mapping
- Access control: least-privilege Graph and Azure permissions, managed identity recommendation.
- Audit logging: persisted audit records plus request correlation ID.
- Data minimization: redaction before model calls and optional raw-upload retention toggle.
- Secure development: unit tests, Dockerized local environment, and dependency ranges.

## Azure Deployment Notes
### Container Apps
1. Build and push the API and UI images.
2. Create Azure Container Apps for `api` and `ui`.
3. Configure ingress for both services.
4. Set `STREAMLIT_BACKEND_URL` in the UI app to the API URL.
5. Replace SQLite with Azure Database for PostgreSQL by updating `DATABASE_URL`.

### Managed Identity
1. Assign a system-managed identity to the API container app.
2. Grant that identity access to Azure OpenAI and Graph according to least privilege.
3. Replace local `AZURE_OPENAI_API_KEY` and `GRAPH_ACCESS_TOKEN` patterns with token acquisition in the Azure deployment path.

### Azure Portal Web-App Direction
If you later want this as a web app in Azure Portal, the current design maps cleanly to Azure Container Apps or Azure App Service. Container Apps is the better next step if you want the API and Streamlit UI separated cleanly.

## Limitations
- Browser analysis is stubbed locally by default.
- The Graph path expects a local bearer token unless you add managed identity plumbing.
- The local heuristic fallback is intentionally simple and not a substitute for model-backed triage.
- SQLite is used by default for speed, not for multi-user production scale.

## Roadmap For Phase 2
- PostgreSQL and richer report filtering
- RBAC and analyst authentication
- Real isolated Playwright worker
- Azure AD and managed identity token flows in code
- Historical search and clustering
- Ticketing and case-management integrations
- Optional LangChain only if retrieval or agent workflows justify it

## Demo Script For Leadership
1. Start the stack with `./start.sh`.
2. Open the Streamlit UI on port `8501`.
3. Run the sample phishing email through the phishing page.
4. Show the structured verdict, evidence, and rendered report.
5. Run the sample findings CSV and show normalization plus draft ticket output.
6. Open the saved reports page to show persistence and traceability.

## Retention And Advisory Use
This MVP is designed for human-in-the-loop triage. It does not perform automatic enforcement, containment, or case closure. Retention for raw uploads should be defined by your internal policy before production rollout.
