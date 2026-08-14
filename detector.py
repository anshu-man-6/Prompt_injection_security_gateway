import os
import joblib
from rules import analyze_rules

MODEL_PATH = "model.joblib"

_model = None

def load_model():
    global _model
    if _model is None and os.path.exists(MODEL_PATH):
        _model = joblib.load(MODEL_PATH)
    return _model

def ml_analyze(text: str):
    model = load_model()
    if model is None:
        return {
            "available": False,
            "malicious_probability": None,
            "prediction": "unavailable"
        }

    probability = float(model.predict_proba([text])[0][1])
    prediction = "malicious" if probability >= 0.5 else "benign"

    return {
        "available": True,
        "malicious_probability": round(probability, 4),
        "prediction": prediction
    }

def final_decision(rule_result, ml_result):
    rule_score = rule_result["score"]

    if ml_result["available"]:
        ml_score = ml_result["malicious_probability"] * 100
        # Conservative hybrid: rules catch explicit attacks, ML catches variants.
        final_score = (0.60 * rule_score) + (0.40 * ml_score)
    else:
        final_score = rule_score

    final_score = round(min(max(final_score, 0), 100), 2)

    if final_score >= 75:
        classification = "MALICIOUS"
        action = "BLOCK"
    elif final_score >= 40:
        classification = "SUSPICIOUS"
        action = "REVIEW"
    else:
        classification = "SAFE"
        action = "ALLOW"

    return final_score, classification, action

def explain(text: str, rule_result, ml_result, classification):
    categories = rule_result["categories"]

    if categories:
        readable = ", ".join(c.replace("_", " ") for c in categories)
        reason = f"Detected security indicators: {readable}."
    elif classification == "SAFE":
        reason = "No strong prompt-injection indicators were detected."
    else:
        reason = "The ML classifier found the input unusual, but rule evidence was limited."

    return reason

def detect(text: str):
    rule_result = analyze_rules(text)
    ml_result = ml_analyze(text)
    score, classification, action = final_decision(rule_result, ml_result)

    return {
        "classification": classification,
        "risk_score": score,
        "action": action,
        "categories": rule_result["categories"],
        "rule_analysis": rule_result,
        "ml_analysis": ml_result,
        "explanation": explain(text, rule_result, ml_result, classification)
    }
