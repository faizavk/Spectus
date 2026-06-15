"""
Nexus Correlation Engine
Correlates multiple inputs (message + URL + UPI) into a unified threat assessment.
Detects cross-channel scam workflows — e.g. message leads to URL leads to UPI payment.

Based on documented multi-channel scam patterns from MHA and I4C advisories.
"""

import httpx
import json
from config import settings
from services.severity import calculate_severity

GROQ_API_URL = "https://api.groq.com/openai/v1/chat/completions"
MODEL = "llama-3.1-8b-instant"

# Known cross-channel scam workflows from documented cases
CROSS_CHANNEL_PATTERNS = [
    {
        "name": "Digital Arrest Full Workflow",
        "pattern": ["digital_arrest", "authority", "payment"],
        "channels": ["message", "url", "upi"],
        "description": "Complete digital arrest operation: initial contact → fake document URL → payment extraction",
        "confidence_boost": 0.15,
        "severity": "CRITICAL",
        "source": "MHA advisory + CBI Operation Chakra V documentation"
    },
    {
        "name": "KYC Phishing Chain",
        "pattern": ["kyc", "verify", "otp"],
        "channels": ["message", "url"],
        "description": "KYC expiry SMS → phishing URL → OTP harvest → account drain",
        "confidence_boost": 0.12,
        "severity": "HIGH",
        "source": "RBI circular Sep 2021"
    },
    {
        "name": "Job Scam Funnel",
        "pattern": ["job", "registration", "payment"],
        "channels": ["message", "upi"],
        "description": "WhatsApp job offer → registration fee via UPI → disappear",
        "confidence_boost": 0.10,
        "severity": "HIGH",
        "source": "JobsBob India 2026, FTC advisory"
    },
    {
        "name": "Investment Fraud Pipeline",
        "pattern": ["investment", "returns", "telegram"],
        "channels": ["message", "url", "upi"],
        "description": "Telegram group invite → fake trading platform → UPI deposit",
        "confidence_boost": 0.10,
        "severity": "CRITICAL",
        "source": "SEBI investor awareness, Kaval India 2026"
    },
    {
        "name": "Lottery Advance Fee Chain",
        "pattern": ["lottery", "prize", "fee"],
        "channels": ["message", "upi"],
        "description": "Congratulations SMS → fee collection via UPI → more fees",
        "confidence_boost": 0.08,
        "severity": "MEDIUM",
        "source": "Cyber Dost advisory"
    },
]

def detect_cross_channel_pattern(
    message_result: dict = None,
    url_result: dict = None,
    upi_result: dict = None
) -> dict:
    """
    Detect if multiple inputs form a known cross-channel scam workflow.
    """
    # Extract signals from each channel
    channels_active = []
    all_categories = []
    all_tactics = []

    if message_result and message_result.get("is_scam"):
        channels_active.append("message")
        if message_result.get("scam_type"):
            all_categories.append(message_result["scam_type"])
        tactics = message_result.get("behavioral", {}).get("tactics_detected", [])
        all_tactics.extend([t.lower() for t in tactics])

    if url_result and url_result.get("verdict") in ["DANGEROUS", "SUSPICIOUS"]:
        channels_active.append("url")
        all_categories.append("phishing_url")

    if upi_result and upi_result.get("is_fraud"):
        channels_active.append("upi")
        if upi_result.get("fraud_type"):
            all_categories.append(upi_result["fraud_type"])

    if len(channels_active) < 2:
        return {
            "cross_channel_detected": False,
            "channels_analyzed": channels_active,
            "message": "Provide inputs from multiple channels (message + URL or UPI) for cross-channel correlation."
        }

    # Check against known patterns
    matched_pattern = None
    for pattern in CROSS_CHANNEL_PATTERNS:
        pattern_channels = pattern["channels"]
        pattern_keywords = pattern["pattern"]

        # Check if enough channels match
        channel_match = sum(1 for ch in channels_active if ch in pattern_channels)
        # Check if keywords match categories/tactics
        keyword_match = sum(
            1 for kw in pattern_keywords
            if any(kw in cat for cat in all_categories) or
               any(kw in tac for tac in all_tactics)
        )

        if channel_match >= 2 and keyword_match >= 1:
            matched_pattern = pattern
            break

    # Calculate unified confidence
    confidences = []
    if message_result:
        confidences.append(message_result.get("ensemble_confidence", 0))
    if url_result:
        confidences.append(url_result.get("risk_score", 0) / 100)
    if upi_result:
        confidences.append(upi_result.get("confidence", 0))

    base_confidence = sum(confidences) / len(confidences) if confidences else 0

    # Boost confidence if cross-channel pattern detected
    if matched_pattern:
        unified_confidence = min(base_confidence + matched_pattern["confidence_boost"], 0.99)
        pattern_name = matched_pattern["name"]
        pattern_desc = matched_pattern["description"]
        severity = matched_pattern["severity"]
        source = matched_pattern["source"]
    else:
        unified_confidence = base_confidence
        pattern_name = "Multi-Channel Scam"
        pattern_desc = f"Suspicious activity detected across {len(channels_active)} channels simultaneously"
        severity = "HIGH"
        source = "Cross-channel correlation analysis"

    # Build threat timeline from active channels
    timeline = _build_threat_timeline(
        channels_active,
        message_result,
        url_result,
        upi_result,
        matched_pattern
    )

    return {
        "cross_channel_detected": True,
        "channels_analyzed": channels_active,
        "pattern_detected": pattern_name,
        "pattern_description": pattern_desc,
        "unified_confidence": round(unified_confidence, 3),
        "unified_confidence_pct": round(unified_confidence * 100),
        "severity": severity,
        "confidence_boost": matched_pattern["confidence_boost"] if matched_pattern else 0,
        "threat_timeline": timeline,
        "source": source,
        "individual_scores": {
            "message": round(message_result.get("ensemble_confidence", 0) * 100) if message_result else None,
            "url": url_result.get("risk_score") if url_result else None,
            "upi": round(upi_result.get("confidence", 0) * 100) if upi_result else None,
        },
        "verdict": "CONFIRMED SCAM OPERATION" if unified_confidence >= 0.80 else "HIGHLY SUSPICIOUS MULTI-CHANNEL ACTIVITY"
    }

def _build_threat_timeline(
    channels: list,
    message_result: dict,
    url_result: dict,
    upi_result: dict,
    pattern: dict
) -> list:
    """Build a unified threat timeline from active channels."""
    timeline = []
    step = 1

    if "message" in channels:
        scam_type = (message_result or {}).get("scam_type", "unknown")
        is_da = (message_result or {}).get("behavioral", {}).get("digital_arrest", {}).get("is_digital_arrest", False)
        timeline.append({
            "step": step,
            "channel": "MESSAGE",
            "icon": "💬",
            "event": "Initial Contact" if not is_da else "Digital Arrest Initiation",
            "detail": "Victim receives suspicious message via SMS/WhatsApp",
            "risk": "HIGH" if is_da else "MEDIUM"
        })
        step += 1

    if "url" in channels:
        verdict = (url_result or {}).get("verdict", "SUSPICIOUS")
        timeline.append({
            "step": step,
            "channel": "URL",
            "icon": "🔗",
            "event": "Phishing Link Deployed",
            "detail": f"Malicious URL detected ({verdict}) — designed to harvest credentials or install malware",
            "risk": "HIGH" if verdict == "DANGEROUS" else "MEDIUM"
        })
        step += 1

    if "upi" in channels:
        fraud_type = (upi_result or {}).get("fraud_type", "unknown")
        timeline.append({
            "step": step,
            "channel": "UPI",
            "icon": "💸",
            "event": "Payment Extraction Attempt",
            "detail": f"UPI fraud pattern: {fraud_type.replace('_', ' ').title()} — victim pressured to transfer funds",
            "risk": "CRITICAL"
        })
        step += 1

    # Add outcome step
    timeline.append({
        "step": step,
        "channel": "OUTCOME",
        "icon": "⛔",
        "event": "Financial Loss / Identity Theft",
        "detail": "If victim complies: funds transferred, credentials stolen, or identity compromised",
        "risk": "CRITICAL"
    })

    return timeline
