# Dekishield: Zero-Trust AI Privacy & Agent Firewall

A local-first security gateway that sits between users, AI agents, and cloud LLM APIs. It masks secrets and PII before anything leaves your machine, scores the risk, routes sensitive prompts to a local model, and raises alerts.

## Overview

Dekishield inspects every outbound prompt. Sensitive values (API keys, SSNs, card numbers, names, emails) are swapped for placeholders like `[PERSON_1]`, the sanitized prompt goes to the model, and the response is rehydrated locally. Prompts containing critical secrets never go to the cloud at all: they are routed to a local Ollama model, and a SOC alert is raised.

The AI agent itself runs in a network-isolated Docker container whose only way out is the gateway.

## The Problem

- **Data leakage:** prompts can expose PII, credentials, and financial data to third-party servers.
- **Agent exfiltration:** an autonomous agent can be tricked (for example by a poisoned document) into sending data out.
- **Shadow AI:** employees paste data into consumer AI sites, bypassing approved tools.
- **The trade-off:** most teams either block AI completely or rely on manual redaction, which fails.

## Architecture

```text
[ User / Dashboard ]        [ ai-sandbox container ]
        |                     (internal network, no internet route)
        | HTTP                         |
        v                              v
        +-------> [ Gateway (FastAPI, :8000) ] <-------+
                          |
                          +--> Regex secret scanner + Presidio PII scanner
                          +--> Risk engine (0-100)
                          +--> Egress verifier (second, independent check)
                          +--> Route: Groq (cloud) or Ollama (local)
                          +--> Alerts (/api/alerts, alerts.jsonl, optional webhook)
                          +--> MongoDB (audit metadata)
```

## Features

**1. Reversible masking**
Regex rules for API keys (`sk-`, `AKIA`, GitHub and Slack tokens), SSN, credit cards (Luhn-checked), CVV, passwords, Aadhaar, and PAN, plus Microsoft Presidio for names, emails, phone numbers, and IPs. Original values are held in an in-memory vault for the duration of the request and used to rehydrate the response.

**2. Risk scoring and routing**
Any critical secret scores 85 or more and routes to the local model. Minor PII alone is capped at 55 and stays on the cloud route. No single secret can be diluted by other items.

**3. Egress verifier**
Before anything leaves, a second scan checks the outbound text for vault values and secret patterns. If masking missed something, the request is blocked.

**4. Docker sandbox isolation**
The agent container is on an `internal: true` network with no route to the internet, runs with all capabilities dropped, and has memory and process limits. Its only path out is the gateway. The `/probe` command in the agent demonstrates a blocked direct connection and reports it as an alert.

**5. Alerting**
Alerts are kept in memory, written to `alerts.jsonl`, exposed at `/api/alerts`, and optionally posted to a Discord/Slack webhook (`ALERT_WEBHOOK_URL`). Alerts carry metadata only, never raw prompts.

**6. Honey-token canary and human approval**
A planted fake AWS key acts as a canary. If it appears in a tool call, the gateway pauses the action, logs a critical alert, and exposes approve/deny endpoints for a human decision.

**7. Signed audit receipts**
Each processed request returns an HMAC-SHA256 receipt (timestamp, risk score, route, masked entity names). Events are logged to MongoDB as metadata only.

**8. Agentic triage (LangGraph)**
An optional `/api/agent/triage` endpoint runs a LangGraph agent that reads `company_policy.txt` (RAG), can call a `quarantine_user_session` tool, and returns a JSON compliance report.

**9. Shadow AI interceptor**
`shadow_proxy.py` is an optional mitmproxy script that passes intercepted payloads through the same masking pipeline via `/api/shadow-ai/intercept`. It runs on the host, not in Docker.

**10. SOC dashboard**
A React dashboard shows the chat workspace, the outbound payload (wiretap), the risk score, the routing decision, and recent events.

> Note: the `/api/sandbox/attack` and `/api/soc/generate-event` endpoints return scripted demo data to drive the dashboard. They are simulations, not live detections.

## Quick Start

Requirements: Docker Desktop, Node.js (for the dashboard), and a Groq API key.

```bash
cp .env.example .env                              # add your GROQ_API_KEY
cp company_secrets.example.txt company_secrets.txt
docker-compose up -d mongo gateway
docker-compose run --rm agent                     # interactive sandboxed agent
```

In the agent prompt:

- `/probe` tries to reach the internet directly, gets blocked, and raises an alert
- `/secrets` sends the demo secrets file through the firewall
- any other text is sent as a normal prompt

Check alerts:

```bash
curl http://127.0.0.1:8000/api/alerts
```

Dashboard:

```bash
cd frontend
npm install
npm run dev
```

Local routing needs Ollama on the host with `OLLAMA_HOST=0.0.0.0`. Without it, sensitive prompts return an "offline" message, which fails safe because nothing goes to the cloud.

## Try it

Harmless prompt (low risk, cloud route):

```
Explain how a firewall works in simple terms
```

Critical prompt (risk 100, local route, alert raised). All values are fake:

```
AWS key AKIAIOSFODNN7EXAMPLE, password: hunter2, SSN 123-45-6789, card 4111 1111 1111 1111 CVV 123
```

## Project Structure

```text
backend/            FastAPI gateway: privacy.py, alerts.py, database.py, agents.py, main.py
frontend/           React SOC dashboard (Vite + Tailwind)
docker_agent.py     Interactive agent that runs inside the sandbox
shadow_proxy.py     Optional mitmproxy interceptor
company_policy.txt  Policy used by the triage agent (RAG)
docker-compose.yml  Gateway, MongoDB, and isolated agent
```

## Limitations

- Detection is rules plus a pre-trained NER model, not a custom-trained one. Secrets in formats the regexes don't cover can slip through.
- The vault is held in memory only and is returned in API responses to the local client, so keep the gateway bound to localhost.
- `/api/alerts/report` is unauthenticated, which is fine for a local demo but needs auth and rate limiting in production.
- Bank account numbers and IFSC codes are not detected yet.
- This is a demo project and has not been security audited.

## Tech Stack

FastAPI, Microsoft Presidio, spaCy, LangChain/LangGraph, Groq, Ollama, MongoDB, Docker Compose, React, Vite, Tailwind CSS.
