# AI Prompt Injection Security Gateway

A complete educational cybersecurity project that detects likely prompt-injection attempts using:
- Rule-based security checks
- TF-IDF + Logistic Regression ML classifier
- Hybrid risk scoring
- FastAPI REST API
- Simple browser dashboard

## Features

- Detects instruction override
- Detects system-prompt extraction attempts
- Detects role/jailbreak manipulation
- Detects tool/agent manipulation
- Detects data-exfiltration language
- Detects encoded/obfuscated-looking input
- ML classification
- Hybrid risk score
- Explainable result
- JSON API
- Browser dashboard
- Local audit log

## Run

```bash
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
python train_model.py
uvicorn main:app --reload
```

Open:
http://127.0.0.1:8000

API docs:
http://127.0.0.1:8000/docs

## Important

This is a defensive educational detector. It should not be treated as a production security boundary. Detection can have false positives and false negatives.
