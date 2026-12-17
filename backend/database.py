import os
from datetime import datetime
from pymongo import MongoClient

MONGO_URI = os.getenv("MONGO_URI", "mongodb://localhost:27017")
_client = MongoClient(MONGO_URI, serverSelectionTimeoutMS=2000)
_col = _client["zero_trust_firewall"]["logs"]


def log_event(risk_score, route, detail=""):
    """Never crashes the request if Mongo is down."""
    try:
        _col.insert_one({
            "time": datetime.utcnow().isoformat(),
            "risk_score": risk_score,
            "route": route,
            "detail": detail,
        })
    except Exception as e:
        print(f"[database] log_event failed: {e}", flush=True)


def get_recent_logs(limit=20):
    try:
        docs = _col.find({}, {"_id": 0}).sort("time", -1).limit(limit)
        return list(docs)
    except Exception as e:
        print(f"[database] get_recent_logs failed: {e}", flush=True)
        return []