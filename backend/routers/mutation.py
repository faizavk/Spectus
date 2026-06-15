from fastapi import APIRouter
from pydantic import BaseModel
from services.chromadb_service import get_closest_scam
from services.mutation_service import analyze_mutation

router = APIRouter()

class MutationRequest(BaseModel):
    text: str

@router.post("/analyze")
async def mutation_analyze(request: MutationRequest):
    text = request.text.strip()
    if not text:
        return {"error": "Empty text"}
    closest = get_closest_scam(text)
    result = analyze_mutation(text, closest)
    return result
