"""
Advanced AI analysis features:
1. Scam Simulator - predicts what happens if victim responds
2. AI Case Investigator - forensics brief with case ID
3. Scam Psychology Report - scammer objective and strategy
4. Victim Risk Profile - who is most vulnerable
"""
import httpx
import json
import uuid
from datetime import datetime
from config import settings

GROQ_API_URL = "https://api.groq.com/openai/v1/chat/completions"
MODEL = "llama-3.1-8b-instant"

async def _call_groq(system_prompt: str, user_content: str, max_tokens: int = 1000) -> dict:
    if not settings.groq_api_key:
        return None
    headers = {
        "Authorization": f"Bearer {settings.groq_api_key}",
        "Content-Type": "application/json"
    }
    payload = {
        "model": MODEL,
        "messages": [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": user_content}
        ],
        "temperature": 0.2,
        "max_tokens": max_tokens,
        "response_format": {"type": "json_object"}
    }
    try:
        async with httpx.AsyncClient(timeout=30.0) as client:
            response = await client.post(GROQ_API_URL, headers=headers, json=payload)
            response.raise_for_status()
            data = response.json()
            return json.loads(data["choices"][0]["message"]["content"])
    except Exception as e:
        print(f"Groq error in advanced features: {e}")
        return None

# ── SCAM SIMULATOR ─────────────────────────────────────────────
async def generate_scam_simulation(scam_text: str, scam_type: str = None) -> dict:
    """
    Predicts the exact operational steps scammer will take if victim responds.
    Based on documented real-world scam playbooks from MHA, CBI, NCRP advisories.
    """
    system_prompt = """You are a cyber-forensics analyst at India's I4C (Indian Cyber Crime Coordination Centre).
    
Based on this initial scam message, predict the EXACT sequential steps the fraudster will use.
Use your knowledge of documented Indian scam playbooks from MHA advisories, CBI case files, and NCRP reports.

Return ONLY valid JSON:
{
  "simulation_title": "string - name of this scam type",
  "if_victim_responds": "string - 1 sentence on what triggers the next phase",
  "steps": [
    {
      "step": 1,
      "phase": "string - phase name e.g. Trust Building",
      "action": "string - what scammer does",
      "objective": "string - psychological goal",
      "tactic": "string - manipulation technique used",
      "victim_state": "string - how victim feels at this point"
    }
  ],
  "final_outcome": "string - what ultimately happens to victim",
  "average_loss": "string - typical financial loss at this scam type",
  "duration": "string - how long this scam typically runs",
  "escape_window": "string - when victim can still escape",
  "real_case_reference": "string - reference to a real documented case if applicable"
}

Generate exactly 4-5 steps. Be specific and accurate to real Indian scam operations."""

    result = await _call_groq(system_prompt, f"Scam message: {scam_text}\nDetected type: {scam_type or 'unknown'}", max_tokens=1200)

    if not result:
        return _fallback_simulation(scam_type)
    return result

def _fallback_simulation(scam_type: str = None) -> dict:
    if scam_type and "digital_arrest" in scam_type:
        return {
            "simulation_title": "Digital Arrest Scam Playbook",
            "if_victim_responds": "Victim expresses fear or asks questions — scammer escalates to full digital arrest protocol",
            "steps": [
                {"step": 1, "phase": "Initial Contact", "action": "TRAI/courier call claiming illegal parcel or misused number", "objective": "Create initial fear and confusion", "tactic": "Authority impersonation", "victim_state": "Confused and worried"},
                {"step": 2, "phase": "Escalation", "action": "Transfer to fake CBI/NCB officer with badge number", "objective": "Establish police authority", "tactic": "Institutional impersonation", "victim_state": "Frightened, believes it is real"},
                {"step": 3, "phase": "Digital Arrest", "action": "Move victim to Skype/WhatsApp video, show fake CBI logo", "objective": "Isolate victim completely", "tactic": "Isolation and control", "victim_state": "Trapped, afraid to tell family"},
                {"step": 4, "phase": "Extraction", "action": "Demand transfer to fake RBI escrow account for verification", "objective": "Extract first payment", "tactic": "Fake legal process", "victim_state": "Desperate to clear name"},
                {"step": 5, "phase": "Repeated Drain", "action": "New demands every few days with escalating charges", "objective": "Maximum extraction", "tactic": "Sunk cost exploitation", "victim_state": "Deeply invested, cannot stop"}
            ],
            "final_outcome": "Victim loses savings over weeks or months before realizing fraud",
            "average_loss": "Rs 10 lakh to Rs 31 crore (documented cases 2024-2025)",
            "duration": "2 weeks to 6 months",
            "escape_window": "First call — hang up immediately",
            "real_case_reference": "Bengaluru woman lost Rs 31 crore over 6 months (Tribune India, Nov 2025)"
        }
    return {
        "simulation_title": "Advance Fee / Job Scam Playbook",
        "if_victim_responds": "Victim shows interest — scammer moves to trust building phase",
        "steps": [
            {"step": 1, "phase": "Trust Building", "action": "Small real payment made to victim to prove legitimacy", "objective": "Establish credibility", "tactic": "Reciprocity principle", "victim_state": "Pleasantly surprised, trusts the offer"},
            {"step": 2, "phase": "Upgrade", "action": "Offer premium group membership for larger earnings", "objective": "First fee extraction", "tactic": "Upsell after trust established", "victim_state": "Excited about higher earnings"},
            {"step": 3, "phase": "Locked Funds", "action": "Victim sees large balance in app but cannot withdraw", "objective": "Trap victim with visible fake earnings", "tactic": "Sunk cost + loss aversion", "victim_state": "Anxious, wants to recover money"},
            {"step": 4, "phase": "Final Demand", "action": "Require large fee to unlock and withdraw earnings", "objective": "Maximum extraction", "tactic": "Final extraction before vanishing", "victim_state": "Desperate to get money back"},
        ],
        "final_outcome": "Victim loses all invested money, scammer disappears",
        "average_loss": "Rs 5,000 to Rs 5 lakh",
        "duration": "1 to 4 weeks",
        "escape_window": "Before making any payment",
        "real_case_reference": "Student promised Rs 3,000/day for liking videos, lost Rs 10,000 investment (JobsBob India 2026)"
    }

# ── AI CASE INVESTIGATOR ────────────────────────────────────────
async def generate_case_investigation(
    scam_text: str,
    scam_type: str,
    confidence: float,
    behavioral_data: dict,
    signals: dict
) -> dict:
    """
    Generates a professional cyber-forensics investigation brief.
    Styled after actual CBI/I4C case summaries.
    """
    case_id = f"SS-2026-{uuid.uuid4().hex[:6].upper()}"
    timestamp = datetime.now().strftime("%d %b %Y, %H:%M IST")

    system_prompt = """You are a senior cyber-forensics analyst at India's Cyber Crime Coordination Centre (I4C).
    
Generate a professional case investigation brief for this scam message.
Base your analysis on real documented Indian cybercrime patterns from MHA, CBI, NCRP data.

Return ONLY valid JSON:
{
  "threat_actor_group": "string - name of likely criminal group/operation e.g. Jamtara Network, Cambodia Ring",
  "threat_actor_description": "string - 1-2 sentences about this criminal network",
  "operation_mode": "string - how this criminal network operates",
  "evidence_summary": ["string", "string", "string"],
  "psychological_weapons": ["string", "string"],
  "infrastructure_used": ["string", "string"],
  "linked_campaigns": ["string", "string"],
  "risk_to_victim": "CRITICAL / HIGH / MEDIUM",
  "recommended_actions": ["string", "string", "string"],
  "legal_sections_applicable": ["string", "string"],
  "investigation_notes": "string - 2-3 sentences of analyst notes"
}"""

    context = f"""
Scam text: {scam_text}
Detected type: {scam_type}
Confidence: {round(confidence * 100)}%
Tactics detected: {behavioral_data.get('tactics_detected', [])}
Manipulation score: {behavioral_data.get('manipulation_score', 0)}/10
Digital arrest: {behavioral_data.get('digital_arrest', {}).get('is_digital_arrest', False)}
"""

    result = await _call_groq(system_prompt, context, max_tokens=1000)

    if not result:
        result = _fallback_investigation(scam_type)

    return {
        "case_id": case_id,
        "timestamp": timestamp,
        "status": "ACTIVE INVESTIGATION",
        "confidence_pct": round(confidence * 100),
        "scam_type": scam_type,
        **result
    }

def _fallback_investigation(scam_type: str) -> dict:
    if scam_type and "digital_arrest" in scam_type:
        return {
            "threat_actor_group": "Cambodia-Based Digital Arrest Ring",
            "threat_actor_description": "Transnational criminal network operating from Southeast Asia, primarily Cambodia and Myanmar, using mule accounts and hawala channels in India.",
            "operation_mode": "VoIP spoofing for caller ID manipulation, fake CBI/NCB impersonation via video call with forged documents, mule bank accounts for fund layering",
            "evidence_summary": ["Authority impersonation — CBI/NCB/ED officer claim", "Isolation demand — instructed not to contact family", "Immediate payment demand to fake RBI escrow account"],
            "psychological_weapons": ["Fear of arrest and criminal prosecution", "Institutional trust exploitation (CBI/Supreme Court)"],
            "infrastructure_used": ["VoIP spoofed numbers (international calls blocked by DoT 2025)", "Skype/WhatsApp video with fake CBI backgrounds", "Mule bank accounts across multiple states"],
            "linked_campaigns": ["Operation Chakra V (CBI Oct 2025 — 40 locations raided)", "I4C blocked 1,700+ Skype IDs and 59,000 WhatsApp accounts"],
            "risk_to_victim": "CRITICAL",
            "recommended_actions": ["Hang up immediately — no government agency arrests via phone", "Call 1930 (National Cybercrime Helpline)", "Report at cybercrime.gov.in", "Inform family immediately"],
            "legal_sections_applicable": ["IT Act Section 66C (identity theft)", "IPC Section 420 (cheating)", "IPC Section 506 (criminal intimidation)"],
            "investigation_notes": "Digital arrest scams are India's fastest-growing cyber fraud. CBI Operation Chakra V (Oct 2025) revealed operators based in Cambodia using domestic mule networks. Victims extorted multiple times over weeks. Supreme Court took suo motu cognizance Oct 2024."
        }
    return {
        "threat_actor_group": "Jamtara-Linked Fraud Network",
        "threat_actor_description": "Domestic fraud network using social engineering, often linked to Jamtara district pattern of operations with distributed call centers.",
        "operation_mode": "WhatsApp/Telegram mass messaging, advance fee extraction, fake job portals",
        "evidence_summary": ["Advance fee demand before any service", "Unrealistic salary/income promises", "Urgency pressure with limited time offer"],
        "psychological_weapons": ["Income anxiety exploitation", "Fear of missing out (FOMO)"],
        "infrastructure_used": ["WhatsApp bulk messaging", "Telegram groups for task delivery", "UPI for fee collection"],
        "linked_campaigns": ["FTC documented 20,000 task scam cases H1 2024", "400% surge in task scams 2023-2024"],
        "risk_to_victim": "HIGH",
        "recommended_actions": ["Do not pay any fee", "Verify company on mca.gov.in", "Report to cybercrime.gov.in"],
        "legal_sections_applicable": ["IT Act Section 66D (cheating by personation)", "IPC Section 420 (cheating)"],
        "investigation_notes": "Classic advance fee fraud variant. No legitimate employer charges registration fees. Pattern matches documented Jamtara-style operations targeting job seekers nationwide."
    }

# ── SCAM PSYCHOLOGY REPORT ──────────────────────────────────────
async def generate_psychology_report(scam_text: str, behavioral_data: dict) -> dict:
    """
    Breaks down the psychological manipulation architecture of the scam.
    Based on documented social engineering research.
    """
    system_prompt = """You are a behavioral psychologist specializing in cyber fraud at NCRB India.

Analyze the psychological manipulation architecture of this scam message.
Base on Cialdini's principles of influence and documented Indian fraud psychology research.

Return ONLY valid JSON:
{
  "scammer_objective": "string - primary goal in one sentence",
  "primary_strategy": "string - main psychological approach",
  "manipulation_style": "string - e.g. Authority + Fear, Reward + Urgency",
  "target_emotions": ["string", "string", "string"],
  "cognitive_biases_exploited": [
    {"bias": "string", "how_used": "string"}
  ],
  "cialdini_principles_used": ["string", "string"],
  "vulnerability_factors": "string - what makes people susceptible",
  "why_it_works": "string - 2 sentences explaining psychological effectiveness",
  "counter_psychology": "string - how to mentally resist this manipulation"
}"""

    result = await _call_groq(
        system_prompt,
        f"Scam text: {scam_text}\nTactics detected: {behavioral_data.get('tactics_detected', [])}\nManipulation score: {behavioral_data.get('manipulation_score', 0)}/10",
        max_tokens=800
    )

    if not result:
        return {
            "scammer_objective": "Bypass rational decision-making and extract money before victim can verify",
            "primary_strategy": "Create artificial urgency combined with authority impersonation",
            "manipulation_style": "Authority + Fear + Urgency",
            "target_emotions": ["Fear", "Panic", "Shame"],
            "cognitive_biases_exploited": [
                {"bias": "Authority Bias", "how_used": "Impersonating government/bank officials triggers automatic compliance"},
                {"bias": "Scarcity / Urgency Bias", "how_used": "Time pressure prevents rational verification"},
                {"bias": "Loss Aversion", "how_used": "Fear of losing account/freedom overrides caution"}
            ],
            "cialdini_principles_used": ["Authority", "Scarcity"],
            "vulnerability_factors": "Unfamiliarity with how government agencies actually operate, trust in institutional authority",
            "why_it_works": "The combination of authority and time pressure shuts down the prefrontal cortex's rational decision-making. Victims act from the amygdala's fear response rather than considered judgment.",
            "counter_psychology": "When you feel urgency + fear from an authority figure, treat it as a scam signal. Legitimate institutions always allow time for verification."
        }
    return result

# ── VICTIM RISK PROFILE ─────────────────────────────────────────
async def generate_victim_risk_profile(scam_text: str, scam_type: str) -> dict:
    """
    Identifies who is most vulnerable to this scam type.
    Based on NCRB victim demographics data and I4C reports.
    """
    system_prompt = """You are a victim advocacy analyst at India's National Crime Records Bureau (NCRB).

Based on this scam type and message, identify who is most vulnerable.
Base on documented NCRB victim demographics, I4C reports, and RBI consumer protection data.

Return ONLY valid JSON:
{
  "primary_targets": [
    {"group": "string", "reason": "string", "vulnerability_score": 1-10}
  ],
  "secondary_targets": ["string", "string"],
  "safe_groups": ["string", "string"],
  "demographic_breakdown": {
    "age_most_at_risk": "string",
    "gender_pattern": "string",
    "geography": "string",
    "education_pattern": "string"
  },
  "why_these_targets": "string - 2 sentences",
  "protection_advice_by_group": [
    {"group": "string", "specific_advice": "string"}
  ],
  "ncrb_data_note": "string - relevant statistic if known"
}"""

    result = await _call_groq(
        system_prompt,
        f"Scam: {scam_text[:300]}\nType: {scam_type}",
        max_tokens=800
    )

    if not result:
        return _fallback_risk_profile(scam_type)
    return result

def _fallback_risk_profile(scam_type: str) -> dict:
    if scam_type and "digital_arrest" in scam_type:
        return {
            "primary_targets": [
                {"group": "Senior Citizens (60+)", "reason": "Less familiar with law enforcement procedures, more trusting of authority calls", "vulnerability_score": 10},
                {"group": "Retired Professionals", "reason": "High savings, unfamiliar with scam tactics, respect for authority figures", "vulnerability_score": 9},
                {"group": "Educated Middle Class", "reason": "Paradoxically more vulnerable — fear of reputational damage makes them compliant", "vulnerability_score": 8}
            ],
            "secondary_targets": ["Women living alone", "People with recent legal or financial stress"],
            "safe_groups": ["Cybercrime police officers", "People who have read MHA digital arrest advisories"],
            "demographic_breakdown": {
                "age_most_at_risk": "55-75 years",
                "gender_pattern": "Women slightly more targeted (isolation tactics more effective)",
                "geography": "Urban metro residents — higher savings, more digital exposure",
                "education_pattern": "Higher education does NOT protect — doctors, engineers, retired officers are common victims"
            },
            "why_these_targets": "Digital arrest scams exploit institutional trust and fear of legal consequences. The more a person respects authority and has something to lose, the more vulnerable they are. This is why educated, successful people are disproportionately victimized.",
            "protection_advice_by_group": [
                {"group": "Senior Citizens", "specific_advice": "Share PM Modi's Oct 2024 address on digital arrest scams. Install Spectus. Always verify with family before any payment."},
                {"group": "Working Professionals", "specific_advice": "Know that no government agency has legal authority to conduct video call arrests. Hang up and verify through official channels."}
            ],
            "ncrb_data_note": "Digital arrest scams accounted for 9% of total cybercrime losses in 2025 (Rs 22,495 crore total). A retired merchant navy officer and his 100-year-old father lost Rs 1.29 crore (Aug 2025)."
        }
    return {
        "primary_targets": [
            {"group": "Fresh Graduates & Students", "reason": "Desperate for income, unfamiliar with employment norms, trusting of WFH opportunities", "vulnerability_score": 10},
            {"group": "Homemakers", "reason": "Seeking supplemental income, less exposure to corporate hiring norms", "vulnerability_score": 8},
            {"group": "Unemployed Job Seekers", "reason": "Income anxiety overrides skepticism, willing to try anything", "vulnerability_score": 9}
        ],
        "secondary_targets": ["Recent graduates from tier-2/3 cities", "People who lost jobs recently"],
        "safe_groups": ["HR professionals", "People who know no legitimate employer charges fees"],
        "demographic_breakdown": {
            "age_most_at_risk": "18-30 years",
            "gender_pattern": "Equal targeting, homemakers slightly more for task scams",
            "geography": "Tier 2 and Tier 3 cities where job opportunities are limited",
            "education_pattern": "Class 12 to graduates most targeted"
        },
        "why_these_targets": "Job scams exploit income anxiety and the desperation of unemployment. In a competitive job market, the promise of easy WFH income with high pay overrides critical thinking, especially among those who have been job hunting for months.",
        "protection_advice_by_group": [
            {"group": "Students & Fresh Graduates", "specific_advice": "No legitimate employer contacts via WhatsApp. No job requires payment. Verify all companies on mca.gov.in before engaging."},
            {"group": "Homemakers", "specific_advice": "Genuine WFH opportunities are listed on Naukri, LinkedIn, Indeed — not WhatsApp. Any job asking for payment upfront is always a scam."}
        ],
        "ncrb_data_note": "Task scams surged 400% between 2023-2024. FTC recorded 20,000 cases in H1 2024 alone. Average loss Rs 10,000-Rs 5 lakh."
    }
