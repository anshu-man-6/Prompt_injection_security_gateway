from datetime import datetime, timezone
from pathlib import Path
import json

from fastapi import FastAPI
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, Field

from detector import detect

app = FastAPI(
    title="AI Prompt Injection Security Gateway",
    version="1.0.0",
    description="Defensive prompt-injection detection API."
)

LOG_FILE = Path("security_events.jsonl")

class AnalyzeRequest(BaseModel):
    prompt: str = Field(..., min_length=1, max_length=10000)

@app.get("/", response_class=HTMLResponse)
def home():
    return HTMLResponse(Path("static/index.html").read_text(encoding="utf-8"))

@app.get("/health")
def health():
    return {"status": "ok"}

@app.post("/analyze")
def analyze(request: AnalyzeRequest):
    result = detect(request.prompt)

    event = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "prompt_length": len(request.prompt),
        "classification": result["classification"],
        "risk_score": result["risk_score"],
        "action": result["action"],
        "categories": result["categories"],
    }

    with LOG_FILE.open("a", encoding="utf-8") as f:
        f.write(json.dumps(event) + "\n")

    return result
