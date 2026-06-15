"""
Incident Severity Engine
Classifies scam incidents into CRITICAL / HIGH / MEDIUM / LOW
Based on scam type, confidence, financial risk, and behavioral signals.

Severity definitions based on I4C/MHA cybercrime impact classifications.
"""

from typing import Dict

# Severity weights per scam family
# Based on documented average losses from RBI, MHA, NCRB data
SCAM_SEVERITY_BASE = {
    "digital_arrest_scam": "CRITICAL",   # Avg loss Rs 10L-31Cr, psychological trauma
    "investment_scam": "CRITICAL",        # 75% of all cybercrime losses (Kaval India 2026)
    "kyc_scam": "HIGH",                   # Account takeover, full savings at risk
    "upi_fraud": "HIGH",                  # Direct financial loss, immediate
    "banking_scam": "HIGH",               # Account credentials compromised
    "impersonation_scam": "HIGH",         # Family targeted, emotional manipulation
    "job_scam": "MEDIUM",                 # Advance fee loss, Rs 5K-5L typical
    "delivery_scam": "MEDIUM",            # One-time fee extraction
    "lottery_scam": "MEDIUM",             # Advance fee, usually smaller amounts
    "prize_scam": "MEDIUM",               # Similar to lottery
    "task_scam": "MEDIUM",                # Gradual extraction over weeks
    "utility_scam": "LOW",                # One-time payment, lower amounts
    "tax_scam": "HIGH",                   # Identity theft + financial
    "otp_scam": "HIGH",                   # Account takeover vector
    "unknown": "MEDIUM",
}

SEVERITY_CONFIG = {
    "CRITICAL": {
        "color": "#FF0040",
        "bg": "rgba(255,0,64,.12)",
        "border": "rgba(255,0,64,.4)",
        "icon": "🚨",
        "label": "CRITICAL",
        "description": "Immediate action required. High financial and personal risk.",
        "action": "Call 1930 immediately. Do not comply with any demands."
    },
    "HIGH": {
        "color": "#FF3860",
        "bg": "rgba(255,56,96,.1)",
        "border": "rgba(255,56,96,.3)",
        "icon": "⛔",
        "label": "HIGH",
        "description": "Significant financial risk. Act cautiously.",
        "action": "Do not share any details. Report at cybercrime.gov.in."
    },
    "MEDIUM": {
        "color": "#FFB800",
        "bg": "rgba(255,184,0,.1)",
        "border": "rgba(255,184,0,.3)",
        "icon": "⚠️",
        "label": "MEDIUM",
        "description": "Financial loss likely if engaged. Stay alert.",
        "action": "Do not pay any fees. Verify through official channels."
    },
    "LOW": {
        "color": "#00B4FF",
        "bg": "rgba(0,180,255,.08)",
        "border": "rgba(0,180,255,.25)",
        "icon": "ℹ️",
        "label": "LOW",
        "description": "Minor risk. Exercise standard caution.",
        "action": "Ignore and block the sender."
    }
}

def calculate_severity(
    scam_type: str,
    confidence: float,
    is_digital_arrest: bool,
    manipulation_score: float,
    has_payment_pressure: bool = False,
    has_authority: bool = False
) -> Dict:
    """
    Calculate incident severity based on multiple factors.
    """
    # Start with base severity for scam type
    clean_type = (scam_type or "unknown").lower().replace(" ", "_")
    base = SCAM_SEVERITY_BASE.get(clean_type, "MEDIUM")

    # Digital arrest always CRITICAL regardless of other signals
    if is_digital_arrest:
        severity = "CRITICAL"
    elif base == "CRITICAL":
        severity = "CRITICAL"
    elif base == "HIGH":
        # Upgrade to CRITICAL if confidence very high AND multiple risk signals
        if confidence >= 0.85 and manipulation_score >= 7:
            severity = "CRITICAL"
        elif confidence >= 0.85 and has_payment_pressure and has_authority:
            severity = "CRITICAL"
        else:
            severity = "HIGH"
    elif base == "MEDIUM":
        # Upgrade based on confidence and signals
        if confidence >= 0.85 and (has_payment_pressure or has_authority):
            severity = "HIGH"
        elif confidence >= 0.70:
            severity = "MEDIUM"
        else:
            severity = "MEDIUM"
    else:
        severity = "LOW" if confidence < 0.60 else "MEDIUM"

    # Downgrade if confidence is very low
    if confidence < 0.40 and severity in ["HIGH", "CRITICAL"] and not is_digital_arrest:
        severity = "MEDIUM"

    config = SEVERITY_CONFIG[severity]

    # Build severity factors list
    factors = []
    if is_digital_arrest:
        factors.append("Digital arrest pattern — highest risk category")
    if confidence >= 0.85:
        factors.append(f"High detection confidence ({round(confidence*100)}%)")
    if manipulation_score >= 7:
        factors.append(f"Extreme psychological manipulation (score: {manipulation_score}/10)")
    if has_payment_pressure:
        factors.append("Direct financial pressure detected")
    if has_authority:
        factors.append("Authority impersonation present")
    if base == "CRITICAL":
        factors.append(f"Scam type '{clean_type.replace('_',' ')}' historically causes severe losses")

    return {
        "level": severity,
        "icon": config["icon"],
        "label": config["label"],
        "color": config["color"],
        "bg": config["bg"],
        "border": config["border"],
        "description": config["description"],
        "action": config["action"],
        "factors": factors[:4],
        "financial_risk": _get_financial_risk(clean_type),
    }

def _get_financial_risk(scam_type: str) -> str:
    risks = {
        "digital_arrest_scam": "Rs 10 lakh to Rs 31 crore (documented 2024-2025)",
        "investment_scam": "Rs 1 lakh to Rs 10 crore (75% of cybercrime losses)",
        "kyc_scam": "Full account balance at risk",
        "upi_fraud": "Rs 5,000 to Rs 5 lakh typical",
        "banking_scam": "Full account balance at risk",
        "job_scam": "Rs 1,000 to Rs 5 lakh (advance fees)",
        "lottery_scam": "Rs 500 to Rs 50,000 (processing fees)",
        "delivery_scam": "Rs 200 to Rs 5,000 (customs duty)",
        "tax_scam": "Identity theft + financial loss",
        "impersonation_scam": "Rs 3,000 to Rs 2 lakh (emergency funds)",
    }
    return risks.get(scam_type, "Variable — depends on engagement")
