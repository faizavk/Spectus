from fastapi import APIRouter
from pydantic import BaseModel
from services.url_service import parse_url_features, check_virustotal, check_whois, calculate_url_risk_score
from services.database import insert_community_report

router = APIRouter()

class URLRequest(BaseModel):
    url: str
    location: str = "Unknown"

@router.post("/check")
async def check_url(request: URLRequest):
    url = request.url.strip()
    features = parse_url_features(url)
    domain = features.get("domain", "")
    vt_result = await check_virustotal(url)
    whois_result = await check_whois(domain)
    risk = calculate_url_risk_score(features, vt_result, whois_result)
    if risk["verdict"] in ["DANGEROUS", "SUSPICIOUS"]:
        insert_community_report("url", url[:80], risk["verdict"].lower(), request.location)
    return {
        "url": url, "domain": domain,
        "verdict": risk["verdict"], "risk_score": risk["risk_score"],
        "reasons": risk["reasons"],
        "features": {
            "has_https": features.get("has_https"),
            "is_ip_address": features.get("is_ip_address"),
            "has_suspicious_tld": features.get("has_suspicious_tld"),
            "has_url_shortener": features.get("has_url_shortener"),
            "domain_length": features.get("domain_length"),
        },
        "virustotal": vt_result,
        "whois": whois_result
    }
