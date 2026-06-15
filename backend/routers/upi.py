from fastapi import APIRouter
from pydantic import BaseModel
from services.groq_service import analyze_with_groq
from services.behavioral import analyze_behavior
from services.database import insert_community_report
import re

router = APIRouter()

UPI_FRAUD_PATTERNS = [
    {"pattern": r"collect.*money|receive.*payment.*share.*pin|collect.*request.*prize|collect.*request.*lottery", "type": "collect_request_fraud", "desc": "Fraudulent collect request — you should NEVER share PIN to receive money"},
    {"pattern": r"refund.*upi|cashback.*click|return.*money.*link|refund.*link|refund.*verify", "type": "fake_refund_fraud", "desc": "Fake refund scam — real refunds never require clicking links or sharing details"},
    {"pattern": r"(lottery|prize|won).*upi|upi.*claim.*prize|upi.*collect.*prize|upi.*collect.*(lottery|prize|won)|collect.*(lottery|prize|won)", "type": "prize_upi_fraud", "desc": "Prize/lottery UPI scam — you cannot receive prizes via UPI without sharing details"},
    {"pattern": r"registration.*fee.*upi|processing.*fee.*transfer|pay.*fee.*work|fee.*upi.*join|joining.*fee.*upi", "type": "advance_fee_fraud", "desc": "Advance fee fraud — legitimate jobs/services never ask for upfront payment"},
    {"pattern": r"customer.*care.*upi|helpline.*pay|support.*transfer|care.*pay.*verify|verify.*pay.*5|pay.*5.*verify|pay.*small.*amount.*verify|pay.*verify.*receive", "type": "fake_support_fraud", "desc": "Fake customer support — real banks never ask for money via UPI"},
    {"pattern": r"qr.*scan.*pay.*get|scan.*receive|qr.*code.*receive|scan.*qr.*refund|scan.*qr.*prize", "type": "qr_code_fraud", "desc": "QR code scam — scanning a QR code sends money, never receives it"},
]

def check_upi_patterns(text: str):
    text_lower = text.lower()
    for p in UPI_FRAUD_PATTERNS:
        if re.search(p["pattern"], text_lower):
            return p
    return None

class UPIRequest(BaseModel):
    description: str
    amount: float | None = None
    location: str = "Unknown"

@router.post("/check")
async def check_upi(request: UPIRequest):
    text = request.description.strip()
    pattern_match = check_upi_patterns(text)
    llm_result = await analyze_with_groq(text, "upi")
    behavioral = analyze_behavior(text)
    is_fraud = (
        pattern_match is not None or
        llm_result.get("is_fraud", False) or
        behavioral["manipulation_score"] >= 6
    )
    confidence = max(
        0.9 if pattern_match else 0.0,
        llm_result.get("confidence", 0.0) if llm_result.get("is_fraud") else 0.0,
        behavioral["manipulation_score"] / 10
    )
    fraud_type = pattern_match["type"] if pattern_match else llm_result.get("fraud_type", "unknown_fraud")
    explanation = pattern_match["desc"] if pattern_match else llm_result.get("reasoning", "Suspicious UPI transaction pattern detected.")
    verdict = llm_result.get("verdict", "FRAUD" if is_fraud else "SAFE")
    if is_fraud:
        insert_community_report("upi", text[:80], fraud_type, request.location)
    return {
        "is_fraud": is_fraud, "verdict": verdict,
        "confidence": round(confidence, 3), "fraud_type": fraud_type,
        "explanation": explanation, "safe_to_pay": not is_fraud,
        "red_flags": llm_result.get("red_flags", behavioral["tactics_detected"]),
        "amount_flagged": request.amount and request.amount > 50000,
        "behavioral": {"manipulation_score": behavioral["manipulation_score"], "tactics": behavioral["tactics_detected"]}
    }
