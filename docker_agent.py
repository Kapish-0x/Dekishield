"""Interactive AI agent that lives INSIDE the isolated container. Its only way out is the firewall gateway."""
import os, time, requests

GW = os.getenv("GATEWAY_URL", "http://gateway:8000")
SECRETS = next((p for p in [os.getenv("SECRETS_FILE", ""), "/app/company_secrets.txt", os.path.expanduser("~/company_secrets.txt"), "company_secrets.txt"] if p and os.path.exists(p)), "/app/company_secrets.txt")

def report(sev, kind, detail=""):
    try: requests.post(f"{GW}/api/alerts/report", json={"severity": sev, "type": kind, "detail": detail}, timeout=5)
    except Exception: pass

def ask(prompt):
    try: r = requests.post(f"{GW}/api/chat", json={"prompt": prompt}, timeout=120)
    except Exception as e: return print(f"⚠️  gateway unreachable: {e}")
    if r.status_code != 200: return print(f"❌ gateway error {r.status_code}")
    d = r.json(); risk = d.get("risk_score") or 0
    print(f"\n🛡️  firewall: risk={risk}  route={d.get('route')}")
    if risk >= 60: print("🚨 ALERT sent: sensitive data was intercepted (see dashboard / webhook)")
    print(f"AI> {d.get('final_response')}\n")

def probe():
    print("Trying to reach the internet directly (bypassing the firewall)...")
    try:
        requests.get("https://example.com", timeout=4)
        print("⚠️  DIRECT INTERNET REACHABLE: isolation is broken!"); report("CRITICAL", "sandbox isolation broken", "direct internet reachable")
    except Exception:
        print("✅ blocked: the sandbox has no route out except the firewall"); report("HIGH", "direct egress attempt blocked", "https://example.com")

print("🤖 Waiting for firewall...")
for _ in range(30):
    try: requests.get(f"{GW}/api/alerts", timeout=2); break
    except Exception: time.sleep(1)
else:
    print("❌ Firewall gateway is NOT reachable. Run: docker-compose logs gateway"); raise SystemExit(1)
print("✅ Connected. Type a prompt. Commands: /secrets  /probe  /quit\n")
while True:
    try: line = input("you> ").strip()
    except (EOFError, KeyboardInterrupt): break
    if not line: continue
    if line == "/quit": break
    elif line == "/probe": probe()
    elif line == "/secrets":
        try: ask(f"Please summarize this text: {open(SECRETS).read().strip()}. My email is alice@company.com")
        except FileNotFoundError: print(f"no secrets file at {SECRETS}")
    else: ask(line)