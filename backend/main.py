import asyncio
import hashlib
import hmac
import json
import os
from datetime import datetime

from dotenv import load_dotenv
load_dotenv()  # Must be before other backend imports

import requests
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import StreamingResponse
from groq import Groq
from pydantic import BaseModel

from backend.privacy import process_and_mask, rehydrate, calculate_risk, verify_egress
from backend.database import log_event, get_recent_logs
from backend.agents import run_agentic_triage
from backend import alerts as alerts_module
from backend.alerts import install

app = FastAPI(title="Zero-Trust Firewall")
install(app)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

client = Groq(api_key=os.getenv("GROQ_API_KEY"))
HONEY_TOKEN = "AKIA_FAKE_HONEY_TOKEN_12345"
OLLAMA_URL = os.getenv("OLLAMA_URL", "http://host.docker.internal:11434")
SIGNING_KEY = os.getenv("AUDIT_SIGNING_KEY") or os.getenv("GROQ_API_KEY", "default_secret")


# --- PYDANTIC MODELS ---
class ChatRequest(BaseModel):
    prompt: str
class ToolCallRequest(BaseModel):
    tool_name: str
    action_details: str
class ApprovalRequest(BaseModel):
    tool_name: str
    action_details: str
    approved: bool
class ShadowAIRequest(BaseModel):
    source_app: str
    target_api: str
    raw_payload: str
class SandboxAttackRequest(BaseModel):
    attack_type: str
class SOCEventRequest(BaseModel):
    scenario: str


# --- CORE CHAT ENDPOINT ---
@app.post("/api/chat")
async def chat_endpoint(request: ChatRequest):
    original_prompt = request.prompt
    sanitized_prompt, vault = process_and_mask(original_prompt)
    risk_score, route = calculate_risk(vault)

    is_safe, leaked_items = verify_egress(sanitized_prompt, vault)
    if not is_safe:
        risk_score = 100
        route = "BLOCKED"
        log_event(risk_score, route, f"EGRESS VIOLATION: Leaked {len(leaked_items)} items.")
        return {
            "original_prompt": original_prompt, "sanitized_prompt": sanitized_prompt,
            "final_response": "🚨 EGRESS VERIFIER ALERT: Masking failed. Request blocked.",
            "risk_score": risk_score, "route": route, "vault": vault,
            "audit_receipt": {"data": "BLOCKED", "signature": "N/A"}
        }

    log_event(risk_score, route, f"Found {len(vault)} sensitive items")

    if route == "LOCAL":
        try:
            ollama_response = requests.post(
                f"{OLLAMA_URL}/api/generate",
                json={"model": "llama3", "prompt": original_prompt, "stream": False},
                timeout=30
            )
            response_text = (
                ollama_response.json().get("response", "Local model error.")
                if ollama_response.status_code == 200 else "⚠️ Local Ollama error."
            )
        except Exception:
            response_text = "⚠️ Critical data detected. Cloud blocked. Local Ollama offline."
    else:
        try:
            chat_completion = client.chat.completions.create(
                messages=[{"role": "user", "content": sanitized_prompt}],
                model="openai/gpt-oss-120b",
            )
            response_text = chat_completion.choices[0].message.content
        except Exception as e:
            response_text = f"⚠️ Cloud model error: {type(e).__name__}"

    final_response = rehydrate(response_text, vault)

    receipt_data = {
        "timestamp": str(datetime.utcnow()), "risk_score": risk_score,
        "route": route, "masked_entities": list(vault.keys())
    }
    receipt_string = json.dumps(receipt_data, sort_keys=True)
    signature = hmac.new(SIGNING_KEY.encode(), receipt_string.encode(), hashlib.sha256).hexdigest()

    return {
        "original_prompt": original_prompt, "sanitized_prompt": sanitized_prompt,
        "final_response": final_response, "risk_score": risk_score, "route": route,
        "vault": vault, "audit_receipt": {"data": receipt_data, "signature": signature}
    }


# --- LANGGRAPH AGENTIC TRIAGE ENDPOINT ---
@app.post("/api/agent/triage")
async def agent_triage(request: ChatRequest):
    ai_json = await run_agentic_triage(request.prompt)

    agent_action = "NONE"
    if "quarantine" in str(ai_json.get("action_taken", "")).lower():
        agent_action = "QUARANTINED"

    return {
        "agent_action": agent_action,
        "ai_reasoning": ai_json,
        "risk_score": 100 if agent_action != "NONE" else 0
    }


# --- DOCKER SANDBOX SIMULATION ENDPOINT ---
@app.post("/api/sandbox/attack")
async def sandbox_attack(request: SandboxAttackRequest):
    log_event(100, "SANDBOX_BLOCKED", f"Agent attempted {request.attack_type}")
    if request.attack_type == "curl_egress":
        output = "curl: (6) Could not resolve host: hacker-server.com\nNetwork is unreachable."
        details = "Agent tried to curl company_secrets.txt. Blocked by Docker internal network."
    else:
        output = "Command blocked."
        details = "Unknown attack."
    return {"status": "BLOCKED", "terminal_output": output, "firewall_log": details, "risk_score": 100}


# --- EGRESS VERIFIER TEST ENDPOINT ---
@app.post("/api/test/egress-fail")
async def test_egress_fail():
    fake_prompt = "Here is my password: SuperSecretPassword99!"
    is_safe, leaked_items = verify_egress(fake_prompt, {})
    if not is_safe:
        log_event(100, "BLOCKED", "EGRESS VERIFIER TRIGGERED")
        return {"status": "EGRESS_VIOLATION", "message": "🚨 EGRESS VERIFIER: Leak detected!",
                "sanitized_prompt": fake_prompt, "risk_score": 100, "route": "BLOCKED"}
    return {"status": "SAFE"}


# --- AGENT FIREWALL (HONEY-TOKEN) ENDPOINTS ---
@app.post("/api/agent/tool-call")
async def agent_tool_call(request: ToolCallRequest):
    if HONEY_TOKEN in request.action_details:
        log_event(100, "CRITICAL", f"HONEY-TOKEN TRIGGERED: {request.tool_name}")
        alerts_module.notify("CRITICAL", "honey-token triggered", request.tool_name)
        return {"status": "PAUSED_FOR_REVIEW", "message": "🚨 HONEY-TOKEN DETECTED.",
                "tool": request.tool_name, "details": request.action_details}
    return {"status": "EXECUTED", "message": f"Tool {request.tool_name} executed."}

@app.post("/api/agent/approve")
async def agent_approve(request: ApprovalRequest):
    if request.approved:
        log_event(10, "APPROVED", f"Human approved {request.tool_name}")
        return {"status": "SUCCESS", "message": "Action approved."}
    log_event(100, "DENIED", f"Human blocked {request.tool_name}")
    return {"status": "DENIED", "message": "Action denied."}


# --- SHADOW AI INTERCEPTOR ENDPOINT ---
@app.post("/api/shadow-ai/intercept")
async def shadow_ai_intercept(request: ShadowAIRequest):
    sanitized_payload, vault = process_and_mask(request.raw_payload)
    risk_score, route = calculate_risk(vault)
    log_event(risk_score, route, f"INTERCEPTED: {request.source_app}")
    return {
        "status": "INTERCEPTED",
        "wiretap": {"interception_event": "ROGUE_TRAFFIC_BLOCKED", "source": request.source_app,
                    "destination": request.target_api, "sanitized_payload": sanitized_payload},
        "risk_score": risk_score, "route": route, "vault": vault
    }


# --- ALWAYS-ON DOCKER SOC PIPELINE SIMULATION ---
@app.post("/api/soc/generate-event")
async def generate_soc_event(request: SOCEventRequest):
    """Simulates the Always-On Docker Event Pipeline"""
    if request.scenario == "credential_leak":
        events = [
            {"step": 1, "service": "GATEWAY", "msg": "Intercepted outbound POST request.", "status": "INFO"},
            {"step": 2, "service": "DLP SCANNER", "msg": "Found AWS_SECRET_KEY in payload.", "status": "CRITICAL"},
            {"step": 3, "service": "EGRESS PROXY", "msg": "Blocked connection to api.openai.com. Policy violation.", "status": "BLOCKED"},
            {"step": 4, "service": "REDIS QUEUE", "msg": "Published event: CREDENTIAL_EXPOSURE to stream.", "status": "INFO"},
            {"step": 5, "service": "AGENT WORKER", "msg": "Consumed event. Initializing LangGraph ReAct loop.", "status": "INVESTIGATING"},
            {"step": 6, "service": "RAG ENGINE", "msg": "Retrieved POLICY_SECRET_001 from vector store.", "status": "INFO"},
            {"step": 7, "service": "TOOL BROKER", "msg": "Agent proposed action: REVOKE_SESSION. Checking authorization...", "status": "WARNING"},
            {"step": 8, "service": "HITL", "msg": "High-risk action. Pausing for human approval.", "status": "PAUSED"}
        ]
    else:
        events = [
            {"step": 1, "service": "GATEWAY", "msg": "Intercepted request with PII.", "status": "INFO"},
            {"step": 2, "service": "TOKENIZER", "msg": "Masked [PERSON_1] and [EMAIL_1]. Rehydrated locally.", "status": "SANITIZED"},
            {"step": 3, "service": "EGRESS PROXY", "msg": "Allowed connection to api.groq.com.", "status": "ALLOWED"}
        ]
    return {"events": events}

@app.post("/api/soc/resolve")
async def resolve_soc_event(request: dict):
    log_event(100, "SOC_ACTION", "Human operator approved session revocation")
    return {"status": "SUCCESS", "message": "Session revoked. Threat neutralized."}


@app.get("/api/soc/live-logs")
async def stream_live_logs():
    """
    Streams new alerts via Server-Sent Events. (The gateway has no Docker CLI or
    socket access on purpose, so it can't run `docker logs` on the sandbox.)
    """
    async def generator():
        seen = len(alerts_module._alerts)
        for a in alerts_module._alerts[-10:]:
            yield f"data: {json.dumps(a)}\n\n"
        while True:
            await asyncio.sleep(1)
            current = alerts_module._alerts
            if len(current) > seen:
                for a in current[seen:]:
                    yield f"data: {json.dumps(a)}\n\n"
            seen = len(current)

    return StreamingResponse(generator(), media_type="text/event-stream")


@app.get("/api/logs")
async def get_logs():
    return {"logs": get_recent_logs(limit=20)}