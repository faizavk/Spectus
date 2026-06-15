import httpx
import json
from config import settings

GROQ_API_URL = "https://api.groq.com/openai/v1/chat/completions"
MODEL = "llama-3.1-8b-instant"

async def analyze_with_groq(text: str, analysis_type: str = "message") -> dict:
    if not settings.groq_api_key:
        return _fallback_response()

    if analysis_type == "message":
        system_prompt = """You are Spectus's AI engine. Analyze the given text for scam indicators.

Return ONLY a valid JSON object with these exact fields:
{
  "is_scam": true/false,
  "confidence": 0.0-1.0,
  "scam_type": "string or null",
  "reasoning": "2-3 sentence explanation",
  "urgency_score": 0-10,
  "authority_score": 0-10,
  "reward_score": 0-10,
  "fear_score": 0-10,
  "manipulation_tactics": ["tactic1", "tactic2"],
  "red_flags": ["flag1", "flag2", "flag3"],
  "verdict": "SCAM / SUSPICIOUS / LEGITIMATE"
}"""

    elif analysis_type == "upi":
        system_prompt = """You are Spectus's UPI fraud detection engine.

Return ONLY a valid JSON object:
{
  "is_fraud": true/false,
  "confidence": 0.0-1.0,
  "fraud_type": "string or null",
  "reasoning": "2-3 sentence explanation",
  "red_flags": ["flag1", "flag2"],
  "safe_to_pay": true/false,
  "verdict": "FRAUD / SUSPICIOUS / SAFE"
}"""
    else:
        system_prompt = "Analyze for scam indicators. Return JSON with is_scam, confidence, reasoning."

    headers = {
        "Authorization": f"Bearer {settings.groq_api_key}",
        "Content-Type": "application/json"
    }
    payload = {
        "model": MODEL,
        "messages": [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": f"Analyze this: {text}"}
        ],
        "temperature": 0.1,
        "max_tokens": 800,
        "response_format": {"type": "json_object"}
    }

    try:
        async with httpx.AsyncClient(timeout=30.0) as client:
            response = await client.post(GROQ_API_URL, headers=headers, json=payload)
            response.raise_for_status()
            data = response.json()
            return json.loads(data["choices"][0]["message"]["content"])
    except httpx.TimeoutException:
        return _fallback_response("timeout")
    except Exception as e:
        print(f"Groq API error: {e}")
        return _fallback_response(str(e))

def _fallback_response(reason: str = "unavailable"):
    return {
        "is_scam": None,
        "confidence": 0.0,
        "scam_type": None,
        "reasoning": f"AI reasoning unavailable ({reason}). Using ML + pattern analysis.",
        "urgency_score": 0,
        "authority_score": 0,
        "reward_score": 0,
        "fear_score": 0,
        "manipulation_tactics": [],
        "red_flags": [],
        "verdict": "UNKNOWN"
    }
