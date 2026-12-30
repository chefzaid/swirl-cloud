---
title: "Console: IAM, secrets, webhooks, apps and AI"
description: Manage Keycloak users and JML offboarding, write-only Vault secrets, signed webhooks, app onboarding, and the Sovereign AI Hub in the Cloud Console.
order: 8
updated: 2026-12-25
---

Beyond live Kubernetes operations, the Swirl Cloud Console provides dedicated workspaces for identity management, write-only secret injection, signed outbound webhooks, application onboarding, and sovereign AI governance. All actions write directly to Keycloak, Vault, GitLab, or the Kubernetes cluster with full audit logging.

## People and Access (Keycloak IAM)

Open **People & Access** (`G` then `I`) to administer Keycloak users and groups without switching to the Keycloak admin console:

- **Users and invitations:** Create new staff accounts, assign initial access groups (`access-portal`, `access-grafana`, `access-argocd`, `platform-readers`, or `platform-admins`), and send onboarding invitations.
- **Password and MFA resets:** Trigger a required password update or reset a lost authenticator or passkey directly from a user's row.
- **Active SSO sessions:** Inspect currently signed-in sessions and revoke a compromised session immediately.
- **One-click Joiner/Mover/Leaver (JML) offboarding:** Disable a departing person's account, revoke all active SSO sessions, strip group memberships, and record an auditor-ready offboarding receipt in a single action.
- **Self-lockout guard:** The control plane refuses to remove or disable the last active `platform-admins` account, preventing accidental administrative lockout.

## Config and write-only Vault secrets

Open **Config & Secrets** to manage non-sensitive ConfigMap entries alongside write-only Vault secret paths for your applications:

1. Select the target application and environment (`int`, `uat`, or `prod`).
2. Add individual secret keys or paste a standard `.env` file into the **Bulk `.env` Import** dialog.
3. Submit the write: the control plane writes directly to the application's Vault KV path and returns only the saved key names and version metadata.

> **Write-only guarantee:** Secret values are masked as `********` immediately in the UI and can never be read back through the console or the `/v1` API. Only External Secrets Operator inside the cluster pulls values into pod environments.

## Signed outbound webhooks

Open **Webhooks** to subscribe external ticketing, chat, or automation endpoints to platform events (deployments, alert state transitions, compliance checks, and audit milestones):

- **Anti-SSRF protection:** Every target URL is validated against private IP ranges, loopback addresses, link-local metadata endpoints, and internal cluster DNS names before any request is sent.
- **HMAC-SHA256 signatures:** Each delivery carries an `X-Swirl-Signature-256` header signed with a per-webhook secret so receivers can verify authenticity.
- **Live test and retry queue:** Send a **Test POST** from the console, inspect HTTP status codes and latency in **Delivery History**, and review automatic exponential-backoff retries for failed deliveries.

## Apps, Dev Studio and Capability Catalog

Open **Apps & Dev Studio** to onboard, inspect, and extend applications without hand-crafting boilerplate Kubernetes YAML:

- **Import and contract generator:** Paste a Docker Compose file, Heroku `Procfile`, or `app.json` to generate a concise (under 30 lines) `swirl-app.yaml` onboarding contract automatically mapped to platform add-ons and Vault secrets.
- **Runtime EOL check:** Validates nine supported runtimes (Java, Node.js, Python, Go, .NET, PHP, Ruby, Rust, and static/Nginx) against end-of-life dates before merge.
- **One-click GitLab onboarding MR:** Opens a structured merge request in GitLab with the contract, ExternalSecrets, NetworkPolicies, and Argo CD registration ready for review.
- **Ephemeral MR preview namespaces:** Launch, inspect, and tear down isolated preview environments tied to active GitLab merge requests.
- **Live operational add-ons:** Manage per-app Kubernetes CronJobs, Traefik security and rate-limit middlewares, application `PrometheusRule` alerts, and TLS-encrypted log drains.
- **Extensible `SwirlCatalogPackage` Registry:** Register digest-pinned, SPDX-validated custom service packages (`POST /v1/catalog/packages`) and install or uninstall releases per project directly from **Apps & Marketplace**.
- **GitHub Actions Ephemeral Runner Broker & `actions/cache` v2:** Under **Dev Studio > Disposable CI Runners**, resolve `runs-on: swirl-<size>` labels, launch ephemeral KubeVirt runner VMs, issue audited 30-minute debug SSH grants, and copy the webhook + `actions/cache` v2 broker startup command.
- **Platform Capability Catalog:** Browse all 39 built-in platform modules (identity, observability, security, GitOps, data stores, messaging, Garage COSI + Apache-2.0 SeaweedFS object storage, and backups) with live health and configuration pointers.

## Sovereign AI Model Hub, RAG Workbench and EU AI Act Gateway

Open **AI Model Hub** to run self-hosted open-weight models, ground answers in project documents, track EUR inference costs, and evaluate AI traffic against European regulatory controls:

- **Sovereign AI Inference Playground & OpenAI-compatible API:** Send prompts directly to in-cluster Ollama or vLLM runtimes through `/v1/ai/openai/models`, `/v1/ai/openai/chat/completions`, and `/v1/ai/openai/embeddings` with zero external egress and automatic commercial-licence enforcement.
- **Sovereign AI Usage & EUR Cost Metering:** Inspect real-time request counts, prompt/completion tokens, and exact EUR spend per model (`GET /v1/ai/usage`).
- **Sovereign RAG Workbench:** Ingest project documents (`POST .../rag/ingest`), list or delete indexed documents (`GET/DELETE .../rag/documents`), and run vector similarity retrieval + grounded sovereign LLM synthesis (`POST .../rag/query`) alongside group-scoped ACL retrieval testing.
- **Local model catalog and air-gapped serving:** Review approved open-weight models, license checks for commercial projects, GPU or CPU placement, and data-residency guarantees. Generate air-gapped model-serving manifests or deploy directly to your project namespace when the live cluster driver is active.
- **Kueue GPU fair-share training:** Compile preemptible, hardened GPU fine-tuning queues and jobs with checkpoint-resume pointers and EU AI Act dataset lineage, or submit tenant queue and job manifests directly to clusters with Kueue installed.
- **EU AI Act Art. 50 and Annex III simulator:** Test proposed AI use cases and prompt payloads against transparency disclosure requirements (Article 50) and high-risk system classifications (Annex III), and export a structured governance record for your compliance team.

## Learn more

- [Using the Cloud Console and Diagnostics Hub](cloud-console.md)
- [Console: FinOps, compliance, fleet and IaaS](console-finops-compliance-and-iaas.md)
- [Deploy an application](deploy-an-application.md)
- [The portal, sign-in and accounts](portal-and-accounts.md)
- [Security and compliance](../operations/security.md)
