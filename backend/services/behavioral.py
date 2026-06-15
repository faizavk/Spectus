import re
from typing import Dict, List

URGENCY_PATTERNS = [
    r"\burgent\b", r"\bimmediately\b", r"\bnow\b", r"\btoday only\b",
    r"\blast chance\b", r"\bexpires\b", r"\bwithin \d+ hours?\b",
    r"\bdeadline\b", r"\bact now\b", r"\bdo not delay\b", r"\bfinal notice\b",
    r"\btime.sensitive\b", r"\blimited time\b", r"\bblock(ed|ing)?\b",
    r"\bdo not disconnect\b", r"\bdo not hang up\b",
]

AUTHORITY_PATTERNS = [
    r"\bRBI\b", r"\bSBI\b", r"\bIRCTC\b", r"\bTRAI\b", r"\bCBI\b",
    r"\bpolice\b", r"\bgovernment\b", r"\bminister\b", r"\bofficer\b",
    r"\bbank\b", r"\bIncome Tax\b", r"\bAadhaar\b", r"\bPAN\b",
    r"\bPrime Minister\b", r"\bAmazon\b", r"\bGoogle\b", r"\bMicrosoft\b",
    r"\bofficial\b", r"\bauthority\b", r"\bdepartment\b",
    r"\bNCB\b", r"\bED\b", r"\bSupreme Court\b", r"\bCourt\b",
]

REWARD_PATTERNS = [
    r"\bwon\b", r"\bwinner\b", r"\bcongratulations\b", r"\blottery\b",
    r"\bprize\b", r"\bfree\b", r"\bgift\b", r"\breward\b",
    r"\bearning\b", r"\bincome\b", r"\bprofit\b", r"\bguaranteed returns\b",
    r"\bdouble\b", r"\btriple\b", r"\bmillion\b", r"\blakh\b",
    r"\biPhone\b", r"\bMacBook\b", r"\bcash prize\b", r"\blucky draw\b",
]

FEAR_PATTERNS = [
    r"\barrest\b", r"\bjail\b", r"\blegal action\b", r"\bFIR\b",
    r"\bsuspended\b", r"\bblocked\b", r"\bterminated\b", r"\bpenalty\b",
    r"\bfine\b", r"\bwarrant\b", r"\bcriminal\b", r"\billegal\b",
    r"\bfraud detected\b", r"\bsuspicious activity\b", r"\bcompromised\b",
    r"\bdeactivated\b", r"\bcourt\b", r"\bprosecution\b",
    r"\bdigital arrest\b", r"\bunder arrest\b", r"\bdetained\b",
]

PERSONAL_INFO_REQUEST_PATTERNS = [
    r"\bOTP\b", r"\bCVV\b", r"\bPIN\b", r"\bpassword\b",
    r"\bbank details\b", r"\baccount number\b", r"\bcard number\b",
    r"\bAadhaar\b", r"\bPAN\b", r"\bdate of birth\b",
    r"\bsend details\b", r"\bshare details\b", r"\bverify\b",
    r"\bKYC\b", r"\bupdate.*details\b", r"\benter.*details\b",
    r"\bbank account\b", r"\bcredit card\b", r"\bdebit card\b",
    r"\bnet banking\b", r"\blogin.*credential\b", r"\busername\b",
]

PAYMENT_REQUEST_PATTERNS = [
    r"\bpay\b", r"\bpayment\b", r"\bregistration fee\b", r"\bprocessing fee\b",
    r"\bdeposit\b", r"\btransfer\b", r"\bsend money\b", r"\bUPI\b",
    r"\bPhonePe\b", r"\bGPay\b", r"\bPaytm\b", r"\bcustoms duty\b",
    r"\bshipping charges\b", r"\bsecurity deposit\b",
    r"\bfee\b", r"\bcharge\b", r"\bpay.*amount\b", r"\bamount.*pay\b",
    r"\bclicking.*link\b", r"\bclick.*link\b", r"\blink.*pay\b",
]

# ─── DIGITAL ARREST DETECTION ─────────────────────────────────────
# Matches the "Digital Arrest" scam — India's most devastating cyber fraud
# Scammers impersonate CBI/NCB/ED/TRAI, put victim under "digital arrest"
# via video call, demand money to "clear charges"
DIGITAL_ARREST_KEYWORDS = [
    r"\bdigital arrest\b",
    r"\bCBI\s+officer\b",
    r"\bNCB\s+officer\b",
    r"\bED\s+officer\b",
    r"\bnarcotics\b",
    r"\bdrugs\s+found\b",
    r"\bparcel.*narcotics\b",
    r"\bSkype\s+verification\b",
    r"\bvideo\s+call.*officer\b",
    r"\bofficer.*video\s+call\b",
    r"\bdo\s+not\s+tell\s+anyone\b",
    r"\bdo\s+not\s+inform\s+anyone\b",
    r"\bwarrant.*issued\b",
    r"\bSupreme\s+Court.*warrant\b",
    r"\bmoney\s+laundering.*Aadhaar\b",
    r"\bAadhaar.*money\s+laundering\b",
    r"\bunder\s+investigation.*cooperate\b",
    r"\bdo\s+not\s+disconnect\b",
    r"\bstay\s+on\s+the\s+line\b",
    r"\bED\s+raid\b",
]

def is_digital_arrest_scam(text: str) -> dict:
    text_lower = text.lower()
    matched = []
    for pattern in DIGITAL_ARREST_KEYWORDS:
        if re.search(pattern, text, re.IGNORECASE):
            matched.append(pattern.replace(r"\b", "").replace("\\s+", " ").replace("\\", ""))
    is_detected = len(matched) >= 1

    # Also detect combo: authority keyword + isolation keyword
    has_authority = any(re.search(p, text, re.IGNORECASE) for p in [
        r"\bCBI\b", r"\bNCB\b", r"\bED\b", r"\bTRAI\b", r"\bpolice\b", r"\bcourt\b"
    ])
    has_isolation = any(re.search(p, text, re.IGNORECASE) for p in [
        r"\bdo not tell\b", r"\bdo not inform\b", r"\bkeep quiet\b",
        r"\bdo not contact\b", r"\bconfidential\b"
    ])
    has_arrest = any(re.search(p, text, re.IGNORECASE) for p in [
        r"\barrest\b", r"\bwarrant\b", r"\bdetain\b", r"\bjail\b"
    ])

    if has_authority and has_isolation:
        is_detected = True
        matched.append("Authority + Isolation combo")
    if has_authority and has_arrest:
        is_detected = True
        matched.append("Authority + Arrest threat combo")

    return {
        "is_digital_arrest": is_detected,
        "matched_indicators": matched[:5],
        "severity": "CRITICAL" if is_detected else "NONE"
    }

def count_pattern_matches(text: str, patterns: List[str]) -> int:
    count = 0
    for pattern in patterns:
        if re.search(pattern, text, re.IGNORECASE):
            count += 1
    return count

def score_to_10(count: int, max_patterns: int) -> int:
    normalized = min(count / max(max_patterns * 0.4, 1), 1.0)
    return round(normalized * 10)

def analyze_behavior(text: str) -> Dict:
    urgency_count = count_pattern_matches(text, URGENCY_PATTERNS)
    authority_count = count_pattern_matches(text, AUTHORITY_PATTERNS)
    reward_count = count_pattern_matches(text, REWARD_PATTERNS)
    fear_count = count_pattern_matches(text, FEAR_PATTERNS)
    personal_info_count = count_pattern_matches(text, PERSONAL_INFO_REQUEST_PATTERNS)
    payment_count = count_pattern_matches(text, PAYMENT_REQUEST_PATTERNS)

    urgency_score = score_to_10(urgency_count, len(URGENCY_PATTERNS))
    authority_score = score_to_10(authority_count, len(AUTHORITY_PATTERNS))
    reward_score = score_to_10(reward_count, len(REWARD_PATTERNS))
    fear_score = score_to_10(fear_count, len(FEAR_PATTERNS))
    info_score = score_to_10(personal_info_count, len(PERSONAL_INFO_REQUEST_PATTERNS))
    payment_score = score_to_10(payment_count, len(PAYMENT_REQUEST_PATTERNS))

    obfuscation_patterns = [r"[0-9][a-zA-Z]|[a-zA-Z][0-9]", r"\*+", r"\.\.\."]
    obfuscation_count = sum(1 for p in obfuscation_patterns if re.search(p, text))

    manipulation_score = round(
        (urgency_score * 0.2 + authority_score * 0.2 + reward_score * 0.2 +
         fear_score * 0.2 + info_score * 0.1 + payment_score * 0.1), 1
    )

    tactics = []
    if urgency_score >= 4: tactics.append("Artificial Urgency")
    if authority_score >= 4: tactics.append("Authority Impersonation")
    if reward_score >= 4: tactics.append("Reward Baiting")
    if fear_score >= 4: tactics.append("Fear Induction")
    if info_score >= 4: tactics.append("Personal Info Harvesting")
    if payment_score >= 4: tactics.append("Advance Fee / Payment Pressure")
    if obfuscation_count > 0: tactics.append("Text Obfuscation")

    digital_arrest = is_digital_arrest_scam(text)
    if digital_arrest["is_digital_arrest"]:
        tactics.insert(0, "⚠ DIGITAL ARREST SCAM DETECTED")
        manipulation_score = min(manipulation_score + 3.0, 10.0)

    return {
        "urgency_score": urgency_score,
        "authority_score": authority_score,
        "reward_score": reward_score,
        "fear_score": fear_score,
        "info_harvest_score": info_score,
        "payment_pressure_score": payment_score,
        "manipulation_score": manipulation_score,
        "tactics_detected": tactics,
        "obfuscation_detected": obfuscation_count > 0,
        "digital_arrest": digital_arrest,
        "radar_data": [
            {"axis": "Urgency", "value": urgency_score},
            {"axis": "Authority", "value": authority_score},
            {"axis": "Reward Bait", "value": reward_score},
            {"axis": "Fear", "value": fear_score},
            {"axis": "Info Harvest", "value": info_score},
            {"axis": "Payment Push", "value": payment_score},
        ]
    }
