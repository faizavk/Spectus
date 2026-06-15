from fastapi import APIRouter
from pydantic import BaseModel
from typing import Optional
from services.nexus import detect_cross_channel_pattern
from services.groq_service import analyze_with_groq
from services.classifier import classify_text
from services.chromadb_service import get_similarity_score, search_similar_scams, get_closest_scam
from services.behavioral import analyze_behavior
from services.mutation_service import analyze_mutation
from services.url_service import parse_url_features, calculate_url_risk_score
from services.normalizer import analyze_adversarial
from services.severity import calculate_severity
from services.advanced_analysis import generate_case_investigation, generate_scam_simulation
import uuid

router = APIRouter()

class NexusRequest(BaseModel):
    message: Optional[str] = None
    url: Optional[str] = None
    upi_description: Optional[str] = None
    location: str = "Unknown"

@router.post("/correlate")
async def nexus_correlate(request: NexusRequest):
    message_result = None
    url_result = None
    upi_result = None

    # Analyze message if provided
    if request.message and request.message.strip():
        text = request.message.strip()
        adversarial = analyze_adversarial(text)
        normalized = adversarial["normalized_text"]

        ml = classify_text(normalized)
        sim = get_similarity_score(normalized)
        similar = search_similar_scams(normalized, n_results=2)
        closest = get_closest_scam(normalized)
        llm = await analyze_with_groq(normalized, "message")
        behavioral = analyze_behavior(normalized)

        ml_conf = ml["confidence"]
        sim_conf = sim
        beh_conf = min(behavioral["manipulation_score"] / 10.0, 1.0)
        groq_ok = llm.get("verdict") not in ["UNKNOWN", None]

        if groq_ok:
            llm_conf = llm.get("confidence", 0.0) if llm.get("is_scam") else (1 - llm.get("confidence", 0.5))
            ens = round((ml_conf*0.25)+(sim_conf*0.20)+(llm_conf*0.40)+(beh_conf*0.15), 3)
        else:
            ens = round((ml_conf*0.45)+(sim_conf*0.30)+(beh_conf*0.25), 3)

        if behavioral["digital_arrest"]["is_digital_arrest"]:
            ens = max(ens, 0.95)

        scam_type = llm.get("scam_type") or (similar[0]["category"] if similar else None)
        verdict = "SCAM" if ens >= 0.75 else "SUSPICIOUS" if ens >= 0.50 else "LIKELY SAFE"

        message_result = {
            "is_scam": ens >= 0.50,
            "verdict": verdict,
            "ensemble_confidence": ens,
            "scam_type": scam_type,
            "behavioral": behavioral,
            "adversarial": adversarial,
            "reasoning": llm.get("reasoning", "Pattern analysis performed.")
        }

    # Analyze URL if provided
    if request.url and request.url.strip():
        url = request.url.strip()
        features = parse_url_features(url)
        risk = calculate_url_risk_score(features, {"available": False}, {"available": False})
        url_result = {
            "url": url,
            "verdict": risk["verdict"],
            "risk_score": risk["risk_score"],
            "reasons": risk["reasons"]
        }

    # Analyze UPI if provided
    if request.upi_description and request.upi_description.strip():
        upi_text = request.upi_description.strip()
        upi_llm = await analyze_with_groq(upi_text, "upi")
        upi_beh = analyze_behavior(upi_text)
        is_fraud = upi_llm.get("is_fraud", False) or upi_beh["manipulation_score"] >= 6
        upi_result = {
            "is_fraud": is_fraud,
            "verdict": upi_llm.get("verdict", "FRAUD" if is_fraud else "SAFE"),
            "confidence": upi_llm.get("confidence", upi_beh["manipulation_score"] / 10),
            "fraud_type": upi_llm.get("fraud_type", "unknown_fraud"),
            "explanation": upi_llm.get("reasoning", "UPI fraud pattern detected.")
        }

    # Run Nexus correlation
    nexus = detect_cross_channel_pattern(message_result, url_result, upi_result)

    # Generate case investigation for correlated threat
    case = None
    simulation = None
    if nexus.get("cross_channel_detected") and message_result:
        scam_type = message_result.get("scam_type", "unknown")
        behavioral = message_result.get("behavioral", {})
        signals = {"ml_classifier": 0.8, "semantic_similarity": 0.75, "llm_analysis": 0.85, "behavioral_score": behavioral.get("manipulation_score", 7)}
        case = await generate_case_investigation(
            request.message or "Multi-channel scam",
            scam_type, nexus.get("unified_confidence", 0.85),
            behavioral, signals
        )
        simulation = await generate_scam_simulation(request.message or "", scam_type)

    return {
        "nexus": nexus,
        "message_analysis": message_result,
        "url_analysis": url_result,
        "upi_analysis": upi_result,
        "case_investigation": case,
        "simulation": simulation,
        "report_id": str(uuid.uuid4())[:8]
    }
