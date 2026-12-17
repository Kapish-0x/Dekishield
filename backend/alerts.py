"""Alerting for the firewall. Copy to backend/alerts.py, then in backend/main.py add:
       from backend.alerts import install
       install(app)
Alerts carry metadata only (severity, risk, route, source), never the raw prompt."""
import json, os, re, time, threading, urllib.request

LOG = os.getenv("ALERT_LOG", "alerts.jsonl")
HOOK = os.getenv("ALERT_WEBHOOK_URL", "")   # Discord / Slack / any webhook that accepts JSON
_alerts = []
LEAK = re.compile(r"[\w.+-]+@[\w-]+\.[\w.-]+|AKIA[0-9A-Z]{16}|sk-[A-Za-z0-9_-]{16,}|(?i:secret|password|passwd|token)\s*[:=]\s*\S+")

def _post(text):
    try:
        req = urllib.request.Request(HOOK, json.dumps({"content": text, "text": text}).encode(), {"Content-Type": "application/json"})
        urllib.request.urlopen(req, timeout=5)
    except Exception as e:
        print(f"[alerts] webhook failed: {e}", flush=True)

def notify(sev, kind, detail="", src="-"):
    a = {"time": time.strftime("%Y-%m-%d %H:%M:%S"), "severity": sev, "type": kind, "detail": detail, "source": src}
    _alerts.append(a); del _alerts[:-200]
    text = f"🚨 [{sev}] {kind} | source={src} | {detail}"
    print(text, flush=True)
    try:
        with open(LOG, "a") as f: f.write(json.dumps(a) + "\n")
    except Exception: pass
    if HOOK: threading.Thread(target=_post, args=(text,), daemon=True).start()
    return a

def install(app):
    from fastapi import Request, Response

    @app.middleware("http")
    async def watch(request: Request, call_next):
        if request.url.path != "/api/chat": return await call_next(request)
        resp = await call_next(request)
        body = b"".join([c async for c in resp.body_iterator])
        try: d = json.loads(body)
        except Exception: d = {}
        src = request.client.host if request.client else "-"
        route, risk = str(d.get("route", "")), d.get("risk_score") or 0
        out = d.get("sanitized_prompt", "")
        local_or_blocked = re.search("local|ollama|block", route, re.I)
        if isinstance(out, str) and not local_or_blocked and LEAK.search(out):
            notify("CRITICAL", "possible leak: sensitive pattern in outbound payload", f"route={route}", src)
        elif risk >= 60 or "BLOCK" in route.upper():
            notify("HIGH", "risky request intercepted", f"risk={risk} route={route}", src)
        return Response(content=body, status_code=resp.status_code, headers=dict(resp.headers), media_type=resp.media_type)

    @app.get("/api/alerts")
    async def list_alerts(): return _alerts[-50:]

    @app.post("/api/alerts/report")      # the sandbox reports suspicious behaviour here
    async def report(request: Request):
        d = await request.json()
        return notify(d.get("severity", "HIGH"), d.get("type", "sandbox report"), d.get("detail", ""), request.client.host if request.client else "-")