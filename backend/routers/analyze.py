from fastapi import APIRouter
from pydantic import BaseModel
from services.groq_service import analyze_with_groq
from services.classifier import classify_text
from services.chromadb_service import search_similar_scams, get_similarity_score, add_confirmed_scam, get_closest_scam
from services.behavioral import analyze_behavior
from services.mutation_service import analyze_mutation
from services.normalizer import analyze_adversarial
from services.severity import calculate_severity
from services.advanced_analysis import (
    generate_scam_simulation,
    generate_case_investigation,
    generate_psychology_report,
    generate_victim_risk_profile
)
from services.database import insert_scam_report, insert_community_report
from services.graph_service import add_scam_to_graph
import uuid

router = APIRouter()

class MessageRequest(BaseModel):
    text: str
    location: str = "Unknown"

@router.post("/message")
async def analyze_message(request: MessageRequest):
    raw_text = request.text.strip()
    if not raw_text:
        return {"error": "Empty text"}

    # Step 1: Adversarial normalization FIRST
    adversarial = analyze_adversarial(raw_text)
    text = adversarial["normalized_text"]  # Use normalized text for all analysis

    # Step 2: Core signals on normalized text
    ml_result = classify_text(text)
    similarity_score = get_similarity_score(text)
    similar_scams = search_similar_scams(text, n_results=3)
    closest_scam = get_closest_scam(text)
    llm_result = await analyze_with_groq(text, "message")
    behavioral = analyze_behavior(text)

    # Step 3: Ensemble
    ml_confidence = ml_result["confidence"]
    sim_confidence = similarity_score
    behavioral_confidence = min(behavioral["manipulation_score"] / 10.0, 1.0)

    groq_available = llm_result.get("verdict") not in ["UNKNOWN", None]
    if groq_available:
        llm_confidence = llm_result.get("confidence", 0.0) if llm_result.get("is_scam") else (1 - llm_result.get("confidence", 0.5))
        ensemble_confidence = round(
            (ml_confidence * 0.25) + (sim_confidence * 0.20) +
            (llm_confidence * 0.40) + (behavioral_confidence * 0.15), 3
        )
    else:
        # Without Groq: ML carries more weight, behavioral is stronger signal
        ensemble_confidence = round(
            (ml_confidence * 0.50) + (sim_confidence * 0.25) + (behavioral_confidence * 0.25), 3
        )

    # Adversarial boost
    if adversarial["is_adversarial"]:
        ensemble_confidence = min(ensemble_confidence + 0.10, 0.99)

    # Strong signal alignment boost
    strong_signals = sum([
        ml_confidence >= 0.60,
        sim_confidence >= 0.55,
        behavioral["manipulation_score"] >= 4,
        len(behavioral["tactics_detected"]) >= 2,
        behavioral["digital_arrest"]["is_digital_arrest"],
        adversarial["is_adversarial"]
    ])
    if strong_signals >= 3:
        ensemble_confidence = min(ensemble_confidence + 0.15, 0.99)

    if behavioral["digital_arrest"]["is_digital_arrest"]:
        ensemble_confidence = max(ensemble_confidence, 0.95)

    is_scam = ensemble_confidence >= 0.50
    # Without Groq, use slightly lower SCAM threshold since LLM boost is missing
    scam_threshold = 0.70 if groq_available else 0.62
    verdict = "SCAM" if ensemble_confidence >= scam_threshold else "SUSPICIOUS" if ensemble_confidence >= 0.50 else "LIKELY SAFE"
    scam_type = llm_result.get("scam_type") or (similar_scams[0]["category"] if similar_scams else None)
    report_id = str(uuid.uuid4())[:8]

    # Step 4: Severity
    has_payment = any("Payment" in t or "Fee" in t for t in behavioral.get("tactics_detected", []))
    has_authority = any("Authority" in t for t in behavioral.get("tactics_detected", []))
    severity = calculate_severity(
        scam_type or "unknown",
        ensemble_confidence,
        behavioral["digital_arrest"]["is_digital_arrest"],
        behavioral["manipulation_score"],
        has_payment,
        has_authority
    )

    # Step 5: Scam DNA family matching
    scam_dna = _build_scam_dna(similar_scams, sim_confidence, scam_type, behavioral)

    # Step 6: Advanced features
    mutation = analyze_mutation(raw_text, closest_scam)
    simulation = await generate_scam_simulation(text, scam_type)
    signals_dict = {
        "ml_classifier": ml_confidence,
        "semantic_similarity": sim_confidence,
        "llm_analysis": llm_result.get("confidence", 0.0),
        "behavioral_score": behavioral["manipulation_score"]
    }
    case_investigation = await generate_case_investigation(
        text, scam_type or "unknown", ensemble_confidence, behavioral, signals_dict
    )
    psychology_report = await generate_psychology_report(text, behavioral)
    victim_risk = await generate_victim_risk_profile(text, scam_type or "unknown")

    # Persist
    if is_scam:
        insert_scam_report(text, scam_type, ensemble_confidence, "message")
        add_confirmed_scam(text, scam_type or "unknown", f"report_{report_id}")
        add_scam_to_graph(f"report_{report_id}", scam_type or "unknown", text[:100])
        insert_community_report("message", raw_text[:80] + "...", scam_type or "unknown", request.location)

    return {
        "verdict": verdict,
        "ensemble_confidence": ensemble_confidence,
        "is_scam": is_scam,
        "scam_type": scam_type,
        "reasoning": llm_result.get("reasoning", "Pattern-based analysis performed."),
        "adversarial": adversarial,
        "behavioral": behavioral,
        "severity": severity,
        "scam_dna": scam_dna,
        "similar_scams": [{"text": s["text"][:100], "category": s["category"], "source": s.get("source", "database")} for s in similar_scams],
        "mutation": mutation,
        "simulation": simulation,
        "case_investigation": case_investigation,
        "psychology_report": psychology_report,
        "victim_risk": victim_risk,
        "signals": {
            "ml_classifier": round(ml_confidence, 3),
            "semantic_similarity": round(sim_confidence, 3),
            "llm_analysis": round(llm_result.get("confidence", 0.0), 3),
            "behavioral_score": behavioral["manipulation_score"],
            "groq_available": groq_available,
            "adversarial_detected": adversarial["is_adversarial"]
        },
        "report_id": report_id
    }

def _build_scam_dna(similar_scams, sim_confidence, scam_type, behavioral):
    """Build Scam DNA family matching result."""
    if not similar_scams:
        return None

    top_match = similar_scams[0]
    match_pct = round((1 - top_match.get("distance", 0.5)) * 100)
    family = top_match.get("category", scam_type or "unknown")

    # DNA profile from behavioral radar
    radar = behavioral.get("radar_data", [])
    dominant_traits = [
        r["axis"] for r in radar
        if r.get("value", 0) >= 6
    ]

    return {
        "family": family,
        "family_display": family.replace("_", " ").title(),
        "match_pct": match_pct,
        "match_level": "STRONG" if match_pct >= 70 else "MODERATE" if match_pct >= 45 else "WEAK",
        "dominant_traits": dominant_traits,
        "source_text": top_match["text"][:80],
        "source": top_match.get("source", "Spectus corpus")
    }
