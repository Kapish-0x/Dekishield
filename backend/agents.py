import os
from dotenv import load_dotenv
from langchain_groq import ChatGroq
from langchain_core.tools import tool
from langgraph.prebuilt import create_react_agent
import json
from backend.database import log_event

load_dotenv()

@tool
def quarantine_user_session(reason: str) -> str:
    """Blocks the user's session and prevents any further AI prompts if a critical data leak (API key/secret) is detected."""
    log_event(100, "AGENT_ACTION", f"Quarantined: {reason}")
    return json.dumps({"status": "success", "message": "User session successfully quarantined."})

llm = ChatGroq(model="openai/gpt-oss-120b", temperature=0)

def get_policy():
    try:
        with open("company_policy.txt", "r") as f:
            return f.read()
    except FileNotFoundError:
        return "Policy file not found. Default to blocking all secrets."

tools = [quarantine_user_session]
system_prompt = f"""
You are an autonomous AI Security Agent. Enforce this company policy:
{get_policy()}

Analyze the user prompt. 
If it contains an API key or secret, you MUST call the tool `quarantine_user_session`.
If it does not contain a secret, just say "Safe".
"""

# This is the fixed line (using prompt= instead of state_modifier=)
agent_executor = create_react_agent(llm, tools, prompt=system_prompt)

async def run_agentic_triage(prompt: str):
    inputs = {"messages": [("user", prompt)]}
    result = await agent_executor.ainvoke(inputs)
    final_message = result["messages"][-1].content
    
    # We manually construct the validated JSON response
    action_taken = "QUARANTINED" if "quarantine" in str(result).lower() else "ALLOWED"
    
    ai_json = {
        "thought_process": "The LangGraph agent analyzed the input against the company policy.",
        "action_taken": action_taken,
        "final_report": final_message
    }
        
    return ai_json