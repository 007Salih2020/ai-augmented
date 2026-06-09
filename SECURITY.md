# Security Policy

## Intended Use
This project is an analyst-assist triage MVP. AI output is advisory only. Human validation and approval are required before any response action.

## Security Principles
- least privilege for Azure OpenAI, Graph, and database access
- managed identity preferred in Azure
- no hard-coded secrets in source
- prompt-injection resistance for untrusted evidence
- redact sensitive content before model calls
- log metadata, not raw secrets
- safe failure modes over aggressive automation

## Local Development
- Use `.env.example` as the template for local configuration.
- Never commit real API keys, access tokens, or tenant identifiers.
- Keep `SAVE_RAW_UPLOADS=false` unless an investigation workflow specifically requires stored artifacts.

## Data Handling
- Raw phishing emails and findings can contain secrets, personal data, and attacker-controlled content.
- The service applies regex-based redaction before model calls.
- Audit logs store event metadata and correlation IDs for traceability.
- Retention for uploads, reports, and logs should follow your internal policy before production use.

## Azure Deployment Guidance
- Use managed identity instead of static secrets where possible.
- Restrict outbound access from the API to only required Azure services.
- Place any browser-analysis worker in a separate hardened container or job.
- Review network isolation, logging, and storage settings before production deployment.

## Reporting
If you adapt this repository for a broader environment, report security issues through your internal vulnerability management process rather than exposing a public inbox inside the codebase.
