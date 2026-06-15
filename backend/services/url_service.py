import httpx
import re
import time
from urllib.parse import urlparse
from config import settings

SUSPICIOUS_TLDS = [".xyz", ".tk", ".ml", ".ga", ".cf", ".gq", ".top", ".club", ".info", ".biz"]
BRAND_KEYWORDS = ["sbi", "hdfc", "icici", "amazon", "google", "microsoft", "paytm", "flipkart",
                  "irctc", "uidai", "incometax", "rbi", "npci", "phonepe"]
PHISHING_KEYWORDS = ["login", "verify", "update", "secure", "account", "bank", "kyc",
                     "urgent", "confirm", "validate", "suspend"]

# ── SIMPLE IN-MEMORY CACHE ─────────────────────────────────────
# Prevents duplicate VirusTotal + WHOIS API calls for same domain
# Resets when server restarts — sufficient for hackathon demo
_vt_cache = {}      # domain -> (result, timestamp)
_whois_cache = {}   # domain -> (result, timestamp)
_vt_last_call = 0   # timestamp of last VirusTotal call
VT_RATE_LIMIT_SECONDS = 15   # VirusTotal free tier: 4 req/min = 1 per 15s
CACHE_TTL_SECONDS = 3600     # Cache results for 1 hour

def parse_url_features(url: str) -> dict:
    try:
        parsed = urlparse(url if url.startswith("http") else f"http://{url}")
        domain = parsed.netloc.lower()
        path = parsed.path.lower()
        full = url.lower()
        return {
            "domain": domain,
            "has_https": url.startswith("https"),
            "is_ip_address": bool(re.match(r"^\d+\.\d+\.\d+\.\d+", domain)),
            "has_suspicious_tld": any(domain.endswith(tld) for tld in SUSPICIOUS_TLDS),
            "domain_length": len(domain),
            "has_brand_keyword": any(kw in domain for kw in BRAND_KEYWORDS),
            "has_phishing_keyword": any(kw in full for kw in PHISHING_KEYWORDS),
            "subdomain_count": domain.count("."),
            "has_dash_in_domain": "-" in domain,
            "path_length": len(path),
            "has_url_shortener": any(s in domain for s in ["bit.ly", "tinyurl", "t.co", "goo.gl", "short"]),
        }
    except Exception:
        return {}

async def check_virustotal(url: str) -> dict:
    global _vt_last_call

    if not settings.virustotal_api_key:
        return {"available": False, "reason": "no_api_key"}

    # Check cache first
    domain = urlparse(url if url.startswith("http") else f"http://{url}").netloc.lower()
    if domain in _vt_cache:
        result, ts = _vt_cache[domain]
        if time.time() - ts < CACHE_TTL_SECONDS:
            return {**result, "cached": True}

    # Rate limiting — VirusTotal free tier: 4 req/min
    elapsed = time.time() - _vt_last_call
    if elapsed < VT_RATE_LIMIT_SECONDS:
        # Rate limit hit — return graceful fallback instead of error
        return {
            "available": False,
            "reason": "rate_limited",
            "message": "VirusTotal quota reached — using local heuristics only"
        }

    try:
        import base64
        url_id = base64.urlsafe_b64encode(url.encode()).decode().strip("=")
        headers = {"x-apikey": settings.virustotal_api_key}
        async with httpx.AsyncClient(timeout=15.0) as client:
            response = await client.get(
                f"https://www.virustotal.com/api/v3/urls/{url_id}",
                headers=headers
            )
            _vt_last_call = time.time()

            if response.status_code == 429:
                return {
                    "available": False,
                    "reason": "rate_limited",
                    "message": "VirusTotal daily quota reached — using local heuristics"
                }

            if response.status_code == 200:
                data = response.json()
                stats = data.get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
                result = {
                    "available": True,
                    "malicious": stats.get("malicious", 0),
                    "suspicious": stats.get("suspicious", 0),
                    "harmless": stats.get("harmless", 0),
                    "total_engines": sum(stats.values()),
                    "cached": False
                }
                # Cache the result
                _vt_cache[domain] = (result, time.time())
                return result

    except Exception as e:
        print(f"VirusTotal error: {e}")

    return {"available": False, "reason": "error"}

async def check_whois(domain: str) -> dict:
    if not settings.whois_api_key:
        return {"available": False}

    # Check cache
    if domain in _whois_cache:
        result, ts = _whois_cache[domain]
        if time.time() - ts < CACHE_TTL_SECONDS:
            return {**result, "cached": True}

    try:
        async with httpx.AsyncClient(timeout=10.0) as client:
            response = await client.get(
                "https://www.whoisxmlapi.com/whoisserver/WhoisService",
                params={"apiKey": settings.whois_api_key, "domainName": domain, "outputFormat": "JSON"}
            )
            if response.status_code == 200:
                data = response.json()
                record = data.get("WhoisRecord", {})
                created = record.get("createdDate", "")
                result = {
                    "available": True,
                    "created_date": created,
                    "registrar": record.get("registrarName", "Unknown"),
                    "domain_age_days": _calculate_age(created),
                    "cached": False
                }
                _whois_cache[domain] = (result, time.time())
                return result
    except Exception as e:
        print(f"WHOIS error: {e}")
    return {"available": False}

def _calculate_age(date_str: str) -> int:
    if not date_str:
        return -1
    try:
        from datetime import datetime
        created = datetime.strptime(date_str[:10], "%Y-%m-%d")
        return (datetime.now() - created).days
    except Exception:
        return -1

def calculate_url_risk_score(features: dict, vt: dict, whois: dict) -> dict:
    score = 0
    reasons = []
    if not features.get("has_https"):
        score += 20; reasons.append("No HTTPS encryption")
    if features.get("is_ip_address"):
        score += 40; reasons.append("Direct IP address instead of domain — highly suspicious")
    if features.get("has_suspicious_tld"):
        score += 25; reasons.append("Suspicious top-level domain")
    if features.get("has_url_shortener"):
        score += 25; reasons.append("URL shortener hides real destination")
    if features.get("has_brand_keyword") and features.get("has_dash_in_domain"):
        score += 25; reasons.append("Brand name with dash — likely phishing domain")
    if features.get("has_phishing_keyword"):
        score += 15; reasons.append("Contains phishing keywords in URL")
    if features.get("domain_length", 0) > 30:
        score += 10; reasons.append("Unusually long domain name")
    if features.get("subdomain_count", 0) > 3:
        score += 10; reasons.append("Excessive subdomain nesting")

    if vt.get("available") and vt.get("malicious", 0) > 0:
        score += min(vt["malicious"] * 5, 40)
        reasons.append(f"Flagged by {vt['malicious']} security engines on VirusTotal")
    elif vt.get("reason") == "rate_limited":
        reasons.append("VirusTotal quota reached — local heuristics only")

    if whois.get("available"):
        age = whois.get("domain_age_days", -1)
        if 0 <= age < 30:
            score += 30; reasons.append("Domain created less than 30 days ago")
        elif 0 <= age < 90:
            score += 15; reasons.append("Very new domain (under 90 days)")

    risk_score = min(score, 100)
    verdict = "DANGEROUS" if risk_score >= 70 else "SUSPICIOUS" if risk_score >= 40 else "LIKELY SAFE"
    return {"risk_score": risk_score, "verdict": verdict, "reasons": reasons}
