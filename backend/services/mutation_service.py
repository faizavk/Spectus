import difflib
import re
from typing import Dict, List

def normalize_text(text: str) -> str:
    """Normalize text for comparison."""
    text = text.lower().strip()
    text = re.sub(r'\s+', ' ', text)
    return text

def compute_similarity(text1: str, text2: str) -> float:
    """Compute similarity ratio between two texts."""
    return round(difflib.SequenceMatcher(
        None,
        normalize_text(text1),
        normalize_text(text2)
    ).ratio(), 3)

def generate_diff_tokens(original: str, variant: str) -> List[Dict]:
    """
    Generate token-level diff between known scam and user input.
    Returns list of tokens with change type: equal, insert, delete, replace.
    """
    orig_words = normalize_text(original).split()
    var_words = normalize_text(variant).split()

    matcher = difflib.SequenceMatcher(None, orig_words, var_words)
    tokens = []

    for tag, i1, i2, j1, j2 in matcher.get_opcodes():
        if tag == 'equal':
            for word in orig_words[i1:i2]:
                tokens.append({"word": word, "type": "equal"})
        elif tag == 'replace':
            for word in orig_words[i1:i2]:
                tokens.append({"word": word, "type": "delete"})
            for word in var_words[j1:j2]:
                tokens.append({"word": word, "type": "insert"})
        elif tag == 'delete':
            for word in orig_words[i1:i2]:
                tokens.append({"word": word, "type": "delete"})
        elif tag == 'insert':
            for word in var_words[j1:j2]:
                tokens.append({"word": word, "type": "insert"})

    return tokens

def detect_evasion_techniques(original: str, variant: str) -> List[str]:
    """Detect specific evasion techniques used by scammers."""
    techniques = []

    orig_norm = normalize_text(original)
    var_norm = normalize_text(variant)

    # Check for number substitution (e.g., "0" for "o", "3" for "e")
    digit_sub_pattern = r'[0-9]'
    if re.search(digit_sub_pattern, variant) and not re.search(digit_sub_pattern, original):
        techniques.append("Number-for-letter substitution (e.g. '0' for 'o')")

    # Check for added urgency words
    urgency_words = ["urgent", "immediately", "now", "asap", "quick", "fast", "hurry"]
    added_urgency = [w for w in urgency_words if w in var_norm and w not in orig_norm]
    if added_urgency:
        techniques.append(f"Added urgency language: {', '.join(added_urgency)}")

    # Check for brand name changes
    brands = ["sbi", "hdfc", "icici", "amazon", "google", "flipkart", "paytm", "phonepe"]
    orig_brands = [b for b in brands if b in orig_norm]
    var_brands = [b for b in brands if b in var_norm]
    new_brands = set(var_brands) - set(orig_brands)
    if new_brands:
        techniques.append(f"Brand name substitution: {', '.join(new_brands)}")

    # Check for amount changes
    orig_amounts = re.findall(r'\d+', original)
    var_amounts = re.findall(r'\d+', variant)
    if orig_amounts and var_amounts and orig_amounts != var_amounts:
        techniques.append("Amount/number values changed")

    # Check for URL domain changes
    orig_urls = re.findall(r'https?://\S+|\S+\.\w{2,}', original)
    var_urls = re.findall(r'https?://\S+|\S+\.\w{2,}', variant)
    if (orig_urls or var_urls) and orig_urls != var_urls:
        techniques.append("URL/domain modified")

    # Similarity-based: very high similarity with small changes = deliberate mutation
    sim = compute_similarity(original, variant)
    if 0.6 <= sim <= 0.92:
        techniques.append(f"Deliberate partial mutation (similarity: {int(sim*100)}%)")

    return techniques

def analyze_mutation(user_text: str, closest_scam: Dict) -> Dict:
    """
    Full mutation analysis between user input and closest known scam.
    """
    if not closest_scam or not closest_scam.get("text"):
        return {
            "available": False,
            "reason": "No similar scam found in database"
        }

    known_text = closest_scam["text"]
    similarity = compute_similarity(user_text, known_text)
    diff_tokens = generate_diff_tokens(known_text, user_text)
    evasion_techniques = detect_evasion_techniques(known_text, user_text)

    # Count changes
    changes = [t for t in diff_tokens if t["type"] in ["insert", "delete"]]
    unchanged = [t for t in diff_tokens if t["type"] == "equal"]

    mutation_level = (
        "HIGH" if similarity >= 0.75 else
        "MEDIUM" if similarity >= 0.45 else
        "LOW"
    )

    return {
        "available": True,
        "known_scam_text": known_text,
        "known_scam_category": closest_scam.get("category", "unknown"),
        "similarity_score": similarity,
        "similarity_pct": int(similarity * 100),
        "mutation_level": mutation_level,
        "diff_tokens": diff_tokens[:120],  # limit for frontend
        "total_tokens": len(diff_tokens),
        "changed_tokens": len(changes),
        "unchanged_tokens": len(unchanged),
        "evasion_techniques": evasion_techniques,
        "verdict": (
            f"This message is a {mutation_level.lower()}-mutation variant of a known {closest_scam.get('category', 'scam').replace('_', ' ')}. "
            f"It shares {int(similarity * 100)}% similarity with a confirmed scam in our database."
            if similarity >= 0.35 else
            "This message appears to be a novel scam pattern not closely matching known variants."
        )
    }
