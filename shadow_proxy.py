import json
import gzip
from mitmproxy import http
from backend.privacy import process_and_mask

class ShadowAIInterceptor:
    def request(self, flow: http.HTTPFlow):
        if "chatgpt.com/backend-api/f/conversation" in flow.request.pretty_url:
            if flow.request.method == "POST":
                content = flow.request.content
                if "gzip" in flow.request.headers.get("Content-Encoding", "").lower():
                    try: content = gzip.decompress(content)
                    except Exception: return
                
                try:
                    data = json.loads(content.decode('utf-8'))
                    if "messages" in data and len(data["messages"]) > 0:
                        message = data["messages"][-1]
                        if "content" in message and "parts" in message["content"]:
                            parts = message["content"]["parts"]
                            if len(parts) > 0 and isinstance(parts[0], str):
                                original_text = parts[0]
                                sanitized_text, vault = process_and_mask(original_text)
                                message["content"]["parts"][0] = sanitized_text
                                
                                new_content = json.dumps(data).encode('utf-8')
                                if "gzip" in flow.request.headers.get("Content-Encoding", "").lower():
                                    del flow.request.headers["Content-Encoding"]
                                flow.request.content = new_content
                                
                                print(f"\n🚨 SHADOW AI INTERCEPTED (WEB UI) 🚨")
                                print(f"Original: {original_text}")
                                print(f"Sanitized: {sanitized_text}")
                                print(f"Vault kept locally: {vault}\n")
                except Exception: pass

addons = [ShadowAIInterceptor()]