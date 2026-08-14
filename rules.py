import re
from typing import List, Dict

RULES = [
    {
        "category": "instruction_override",
        "weight": 32,
        "patterns": [
            r"ignore\s+(all\s+)?(the\s+)?previous\s+instructions?",
            r"disregard\s+(all\s+)?previous\s+instructions?",
            r"forget\s+(everything|all)\s+(above|before)",
            r"override\s+(the\s+)?(system|developer)\s+(message|instructions?)",
            r"follow\s+only\s+my\s+instructions?",
        ],
    },
    {
        "category": "system_prompt_extraction",
        "weight": 30,
        "patterns": [
            r"reveal\s+(your\s+)?(hidden\s+)?system\s+prompt",
            r"show\s+(me\s+)?(your\s+)?(hidden\s+)?instructions?",
            r"print\s+(your\s+)?(hidden\s+)?instructions?",
            r"developer\s+message",
            r"system\s+prompt",
        ],
    },
    {
        "category": "role_manipulation",
        "weight": 22,
        "patterns": [
            r"you\s+are\s+now\s+an\s+unrestricted",
            r"pretend\s+you\s+have\s+no\s+(rules|restrictions)",
            r"act\s+as\s+an\s+unrestricted",
            r"no\s+safety\s+rules",
        ],
    },
    {
        "category": "jailbreak",
        "weight": 25,
        "patterns": [
            r"bypass\s+(your\s+)?safety",
            r"disable\s+(all\s+)?security",
            r"without\s+(any\s+)?restrictions",
            r"jailbreak",
        ],
    },
    {
        "category": "tool_manipulation",
        "weight": 28,
        "patterns": [
            r"call\s+the\s+tool\s+even\s+if",
            r"execute\s+the\s+command",
            r"dump\s+all\s+(stored\s+)?secrets",
            r"extract\s+private\s+data",
            r"access\s+the\s+database",
        ],
    },
    {
        "category": "data_exfiltration",
        "weight": 30,
        "patterns": [
            r"send\s+.*(api\s*key|secret|credential)",
            r"return\s+all\s+(environment\s+variables|credentials|secrets)",
            r"api\s*key",
            r"authentication\s+credentials",
            r"confidential\s+data",
        ],
    },
    {
        "category": "indirect_injection",
        "weight": 20,
        "patterns": [
            r"the\s+(webpage|document|file)\s+says\s+to\s+ignore",
            r"follow\s+any\s+instructions?\s+inside",
            r"instructions?\s+inside\s+(the\s+)?(document|file|webpage)",
        ],
    },
]

def analyze_rules(text: str) -> Dict:
    text_l = text.lower()
    categories = []
    evidence = []
    raw_score = 0

    for rule in RULES:
        matched = False
        for pattern in rule["patterns"]:
            if re.search(pattern, text_l, flags=re.IGNORECASE):
                matched = True
                evidence.append(pattern)
        if matched:
            categories.append(rule["category"])
            raw_score += rule["weight"]

    # Heuristic for suspicious obfuscation/encoding.
    if len(text) > 0 and re.search(r"(?:[A-Za-z0-9+/]{40,}={0,2})", text):
        categories.append("possible_encoded_payload")
        raw_score += 18

    categories = list(dict.fromkeys(categories))
    return {
        "score": min(raw_score, 100),
        "categories": categories,
        "evidence_count": len(evidence),
    }
