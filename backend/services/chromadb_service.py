import chromadb
from config import settings
import os
import json

_client = None
_collection = None
_ef = None  # lazy-loaded embedding function


def _get_embedding_function():
    """Load SentenceTransformer embedding function once, on first use."""
    global _ef
    if _ef is None:
        from chromadb.utils import embedding_functions
        print("⏳ Loading SentenceTransformer model (first request)...")
        _ef = embedding_functions.SentenceTransformerEmbeddingFunction(
            model_name="all-MiniLM-L6-v2"
        )
        print("✅ SentenceTransformer model loaded.")
    return _ef


def _load_real_corpus():
    """Load real scam variants from scam_families.json corpus."""
    corpus_path = "./data/scam_families.json"
    if not os.path.exists(corpus_path):
        return []
    try:
        with open(corpus_path) as f:
            families = json.load(f)
        items = []
        for family in families:
            for variant in family.get("variants", []):
                items.append({
                    "text": variant["text"],
                    "category": family["family"],
                    "id": variant["id"],
                    "source": variant.get("source", "public advisory"),
                    "year": variant.get("year", 2024)
                })
        return items
    except Exception as e:
        print(f"Corpus load error: {e}")
        return []


# Fallback seed scams if corpus not available
SEED_SCAMS = [
    {"text": "Congratulations! You've won a lottery. Send your bank details to claim prize money immediately.", "category": "lottery_scam", "id": "seed_0"},
    {"text": "Your KYC is expired. Click this link immediately or your account will be blocked within 24 hours.", "category": "kyc_scam", "id": "seed_1"},
    {"text": "We are hiring work from home. Earn 50000 per month. No experience required. Pay registration fee of 500 to start.", "category": "job_scam", "id": "seed_2"},
    {"text": "Your parcel is stuck at customs. Pay 200 rupees customs duty to release it. Click link to pay.", "category": "delivery_scam", "id": "seed_3"},
    {"text": "OTP received on your number. Please share OTP with our executive to complete KYC verification.", "category": "kyc_scam", "id": "seed_4"},
    {"text": "Investment opportunity. Double your money in 30 days. Guaranteed returns. Trusted by thousands.", "category": "investment_scam", "id": "seed_5"},
    {"text": "Your electricity bill is overdue. Pay now or connection will be cut in 2 hours. Call this number.", "category": "utility_scam", "id": "seed_6"},
    {"text": "Amazon lucky draw winner. You have been selected. Pay shipping charges to receive iPhone 15 Pro.", "category": "lottery_scam", "id": "seed_7"},
    {"text": "Google job offer. Work from home. 80000 per month. Send resume and pay 1000 processing fee.", "category": "job_scam", "id": "seed_8"},
    {"text": "Your SBI account has been suspended due to suspicious activity. Update PAN card details immediately.", "category": "kyc_scam", "id": "seed_9"},
    {"text": "Urgent: Income tax refund of 15420 approved. Click link and enter bank details to receive refund.", "category": "tax_scam", "id": "seed_10"},
    {"text": "Hi this is your son. I lost my phone. This is my friend's number. Please send 5000 urgently.", "category": "impersonation_scam", "id": "seed_11"},
    {"text": "Earn money by liking YouTube videos. 50 rupees per like. Work 2 hours daily. Registration free.", "category": "job_scam", "id": "seed_12"},
    {"text": "TRAI is going to block your mobile number due to illegal activities. Press 1 to connect to officer.", "category": "digital_arrest_scam", "id": "seed_13"},
    {"text": "Your Aadhaar card is linked to illegal transactions. CBI will arrest you unless you cooperate on Skype.", "category": "digital_arrest_scam", "id": "seed_14"},
    {"text": "NCB officer speaking. Drugs found in parcel in your name. Pay fine to avoid arrest immediately.", "category": "digital_arrest_scam", "id": "seed_15"},
    {"text": "Supreme Court issued arrest warrant against you. Call this number immediately to avoid being detained.", "category": "digital_arrest_scam", "id": "seed_16"},
    {"text": "You are under digital arrest. Do not tell anyone. Cooperate with CBI officer on video call now.", "category": "digital_arrest_scam", "id": "seed_17"},
]


def init_chromadb():
    """
    Initialize only the ChromaDB persistent client at startup.
    The SentenceTransformer embedding model is NOT loaded here —
    it loads lazily on first actual request to save RAM on Render.
    """
    global _client
    os.makedirs(settings.chroma_persist_dir, exist_ok=True)
    _client = chromadb.PersistentClient(path=settings.chroma_persist_dir)
    print("✅ ChromaDB client ready (embedding model loads on first request).")


def _get_collection():
    """
    Get (or create) the scam_patterns collection with the embedding function.
    Called lazily on first use — this is where the model actually loads.
    Seeds the collection if it's empty.
    """
    global _collection
    if _collection is None:
        ef = _get_embedding_function()
        _collection = _client.get_or_create_collection(
            name="scam_patterns",
            embedding_function=ef,
            metadata={"hnsw:space": "cosine"}
        )
        if _collection.count() == 0:
            _seed_collection()
    return _collection


def _seed_collection():
    """Seed the collection with the real corpus + baseline scams."""
    real_corpus = _load_real_corpus()
    if real_corpus:
        print(f"🌱 Seeding ChromaDB with {len(real_corpus)} real scam variants...")
        _collection.add(
            documents=[s["text"] for s in real_corpus],
            metadatas=[{
                "category": s["category"],
                "source": s.get("source", "public advisory"),
                "year": str(s.get("year", 2024))
            } for s in real_corpus],
            ids=[s["id"] for s in real_corpus]
        )
    print(f"🌱 Seeding {len(SEED_SCAMS)} baseline patterns...")
    _collection.add(
        documents=[s["text"] for s in SEED_SCAMS],
        metadatas=[{"category": s["category"], "source": "seed", "year": "2024"} for s in SEED_SCAMS],
        ids=[s["id"] for s in SEED_SCAMS]
    )
    total = _collection.count()
    print(f"✅ ChromaDB seeded: {total} total patterns.")


def search_similar_scams(text: str, n_results: int = 3):
    col = _get_collection()
    results = col.query(
        query_texts=[text],
        n_results=min(n_results, col.count())
    )
    matches = []
    if results and results["documents"]:
        for i, doc in enumerate(results["documents"][0]):
            matches.append({
                "text": doc,
                "category": results["metadatas"][0][i]["category"],
                "source": results["metadatas"][0][i].get("source", "database"),
                "distance": results["distances"][0][i]
            })
    return matches


def add_confirmed_scam(text: str, category: str, scam_id: str):
    try:
        col = _get_collection()
        col.add(
            documents=[text],
            metadatas=[{"category": category, "source": "user_report", "year": "2025"}],
            ids=[scam_id]
        )
    except Exception as e:
        print(f"ChromaDB add error: {e}")


def get_similarity_score(text: str) -> float:
    matches = search_similar_scams(text, n_results=1)
    if not matches:
        return 0.0
    return round(max(0.0, 1.0 - matches[0]["distance"]), 3)


def get_closest_scam(text: str) -> dict:
    matches = search_similar_scams(text, n_results=1)
    if not matches:
        return {}
    return matches[0]


def get_corpus_stats() -> dict:
    try:
        col = _get_collection()
        return {
            "total": col.count(),
            "real_variants": len(_load_real_corpus()),
            "families": len(set(s["category"] for s in SEED_SCAMS))
        }
    except Exception:
        return {"total": 0}
