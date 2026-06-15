"""
Adversarial Normalization Pipeline
Detects and normalizes text obfuscation techniques used by scammers
to evade keyword filters and ML classifiers.

Techniques handled:
1. Homoglyph attacks (Cyrillic/Greek chars replacing Latin)
2. Leet speak / character substitution (G00gle, P4ytm)
3. Hidden/invisible Unicode characters
4. Excessive punctuation spacing (P.a.y.t.m)
5. Repeated character padding (Paaaaytm)
6. Zero-width space injection
"""

import re
import unicodedata
from typing import Dict, List, Tuple

# ── HOMOGLYPH MAP ──────────────────────────────────────────────
# Maps visually similar Unicode characters to their ASCII equivalents
# Common in phishing attacks using Cyrillic, Greek, and mathematical symbols
HOMOGLYPH_MAP = {
    # Cyrillic lookalikes
    'а': 'a', 'е': 'e', 'і': 'i', 'о': 'o', 'р': 'p',
    'с': 'c', 'х': 'x', 'у': 'y', 'А': 'A', 'В': 'B',
    'Е': 'E', 'К': 'K', 'М': 'M', 'Н': 'H', 'О': 'O',
    'Р': 'P', 'С': 'C', 'Т': 'T', 'Х': 'X',
    # Greek lookalikes
    'α': 'a', 'β': 'b', 'ε': 'e', 'ι': 'i', 'ο': 'o',
    'τ': 't', 'υ': 'u', 'ν': 'v', 'κ': 'k',
    # Mathematical/styled variants
    '𝐚': 'a', '𝐛': 'b', '𝐜': 'c', '𝐝': 'd', '𝐞': 'e',
    '𝐟': 'f', '𝐠': 'g', '𝐡': 'h', '𝐢': 'i', '𝐣': 'j',
    # Full-width characters (common in Asian spam)
    '０': '0', '１': '1', '２': '2', '３': '3', '４': '4',
    '５': '5', '６': '6', '７': '7', '８': '8', '９': '9',
    'Ａ': 'A', 'Ｂ': 'B', 'Ｃ': 'C', 'Ｄ': 'D', 'Ｅ': 'E',
    # Special punctuation used as letter substitutes
    '|': 'I', '¡': 'i', '£': 'E',
}

# ── LEET SPEAK MAP ─────────────────────────────────────────────
# Maps digit/symbol substitutions back to letters
LEET_MAP = {
    '0': 'o', '1': 'i', '3': 'e', '4': 'a',
    '5': 's', '6': 'g', '7': 't', '8': 'b', '9': 'g',
    '@': 'a', '$': 's', '!': 'i', '+': 't',
}

# ── INVISIBLE/ZERO-WIDTH CHARACTERS ────────────────────────────
INVISIBLE_CHARS = [
    '\u200b',  # Zero-width space
    '\u200c',  # Zero-width non-joiner
    '\u200d',  # Zero-width joiner
    '\u200e',  # Left-to-right mark
    '\u200f',  # Right-to-left mark
    '\u00ad',  # Soft hyphen
    '\ufeff',  # Zero-width no-break space
    '\u2060',  # Word joiner
    '\u180e',  # Mongolian vowel separator
]

# ── SCAMMER KEYWORD TARGETS ─────────────────────────────────────
# Words scammers commonly obfuscate to evade filters
SCAMMER_KEYWORDS = [
    'google', 'amazon', 'flipkart', 'paytm', 'phonepe', 'gpay',
    'sbi', 'hdfc', 'icici', 'rbi', 'uidai', 'aadhaar', 'pan',
    'cbi', 'ncb', 'ed', 'trai', 'income', 'tax', 'refund',
    'otp', 'cvv', 'pin', 'password', 'urgent', 'immediately',
    'arrest', 'warrant', 'legal', 'police', 'court', 'fine',
    'lottery', 'prize', 'winner', 'congratulations', 'claim',
    'kyc', 'verify', 'account', 'blocked', 'suspended', 'freeze',
    'whatsapp', 'telegram', 'skype', 'ncrp', 'cybercrime',
]

def remove_invisible_chars(text: str) -> Tuple[str, List[str]]:
    """Remove invisible/zero-width Unicode characters."""
    detections = []
    original = text
    for char in INVISIBLE_CHARS:
        if char in text:
            text = text.replace(char, '')
            detections.append(f"Zero-width/invisible character (U+{ord(char):04X})")
    return text, detections

def normalize_homoglyphs(text: str) -> Tuple[str, List[str]]:
    """Replace visually similar Unicode chars with ASCII equivalents."""
    detections = []
    result = []
    for char in text:
        if char in HOMOGLYPH_MAP:
            result.append(HOMOGLYPH_MAP[char])
            detections.append(f"Homoglyph: '{char}' → '{HOMOGLYPH_MAP[char]}'")
        else:
            result.append(char)
    return ''.join(result), list(set(detections))

def normalize_leet_speak(text: str) -> Tuple[str, List[str]]:
    """
    Normalize leet speak only in words that match known scammer keywords.
    Avoids over-normalization of legitimate numeric content.
    """
    detections = []
    words = text.split()
    normalized_words = []

    for word in words:
        word_lower = word.lower()
        # Check if this word MIGHT be a obfuscated keyword
        # by trying to convert digits to letters
        candidate = ''.join(LEET_MAP.get(c, c) for c in word_lower)
        candidate_clean = re.sub(r'[^a-z]', '', candidate)

        is_obfuscated = False
        for keyword in SCAMMER_KEYWORDS:
            if (keyword in candidate_clean or candidate_clean in keyword) and \
               keyword not in word_lower and \
               any(c in word for c in '0134567890@$!+'):
                detections.append(f"Leet speak: '{word}' → '{candidate}'")
                normalized_words.append(candidate)
                is_obfuscated = True
                break

        if not is_obfuscated:
            normalized_words.append(word)

    return ' '.join(normalized_words), list(set(detections))

def normalize_dotted_spacing(text: str) -> Tuple[str, List[str]]:
    """
    Normalize P.a.y.t.m style dotted spacing used to evade word filters.
    """
    detections = []
    # Pattern: single chars separated by dots/spaces e.g. P.a.y.m.e.n.t
    pattern = r'\b([A-Za-z]\.){2,}[A-Za-z]\b'
    matches = re.findall(pattern, text)
    if matches:
        normalized = re.sub(pattern, lambda m: m.group(0).replace('.', ''), text)
        detections.append(f"Dotted character spacing detected (e.g. P.a.y.m.e.n.t)")
        return normalized, detections
    return text, detections

def normalize_repeated_chars(text: str) -> Tuple[str, List[str]]:
    """
    Normalize excessive character repetition (Paaaaay → Pay).
    Scammers repeat chars to confuse keyword filters.
    """
    detections = []
    # Replace 3+ repeated chars with 2 (preserves legitimate emphasis like "nooo")
    pattern = r'(.)\1{3,}'
    if re.search(pattern, text):
        normalized = re.sub(pattern, r'\1\1', text)
        detections.append("Excessive character repetition detected")
        return normalized, detections
    return text, detections

def normalize_unicode_confusables(text: str) -> Tuple[str, List[str]]:
    """
    Use Unicode NFKC normalization to handle composed characters.
    """
    try:
        normalized = unicodedata.normalize('NFKC', text)
        if normalized != text:
            return normalized, ["Unicode composed character normalization applied"]
        return text, []
    except Exception:
        return text, []

def analyze_adversarial(text: str) -> Dict:
    """
    Full adversarial analysis pipeline.
    Returns normalized text and complete detection report.
    """
    all_detections = []
    current_text = text

    # Step 1: Remove invisible characters
    current_text, d1 = remove_invisible_chars(current_text)
    all_detections.extend(d1)

    # Step 2: Unicode NFKC normalization
    current_text, d2 = normalize_unicode_confusables(current_text)
    all_detections.extend(d2)

    # Step 3: Homoglyph normalization
    current_text, d3 = normalize_homoglyphs(current_text)
    all_detections.extend(d3[:3])  # Cap to avoid noise

    # Step 4: Dotted spacing
    current_text, d4 = normalize_dotted_spacing(current_text)
    all_detections.extend(d4)

    # Step 5: Repeated characters
    current_text, d5 = normalize_repeated_chars(current_text)
    all_detections.extend(d5)

    # Step 6: Leet speak (only on keyword candidates)
    current_text, d6 = normalize_leet_speak(current_text)
    all_detections.extend(d6[:3])  # Cap to avoid noise

    # Categorize attack types
    attack_types = []
    if d1: attack_types.append("Invisible Character Injection")
    if d3: attack_types.append("Homoglyph Attack")
    if d4: attack_types.append("Character Spacing Obfuscation")
    if d5: attack_types.append("Character Repetition Padding")
    if d6: attack_types.append("Leet Speak Substitution")
    if d2 and not any([d1, d3, d4, d5, d6]): attack_types.append("Unicode Composition")

    is_adversarial = len(all_detections) > 0
    text_changed = current_text.lower() != text.lower()

    return {
        "is_adversarial": is_adversarial,
        "original_text": text,
        "normalized_text": current_text,
        "text_changed": text_changed,
        "attack_types": attack_types,
        "detections": all_detections[:6],  # Cap for display
        "obfuscation_score": min(len(all_detections) * 15, 100),
        "severity": (
            "HIGH" if len(all_detections) >= 3 else
            "MEDIUM" if len(all_detections) >= 1 else
            "NONE"
        )
    }
