from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from contextlib import asynccontextmanager
from routers import analyze, url, upi, community, audio, mutation, nexus
from services.database import init_db
from services.chromadb_service import init_chromadb
from services.classifier import init_classifier

@asynccontextmanager
async def lifespan(app: FastAPI):
    print("🚀 Starting Spectus...")
    init_db()
    init_chromadb()
    init_classifier()
    print("✅ Spectus ready.")
    yield
    print("🛑 Shutting down Spectus...")

app = FastAPI(
    title="Spectus API",
    description="Real-time AI scam detection — Cyber Forensics Platform",
    version="3.0.0",
    lifespan=lifespan
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(analyze.router, prefix="/api/analyze", tags=["Message Analysis"])
app.include_router(url.router, prefix="/api/url", tags=["URL Analysis"])
app.include_router(upi.router, prefix="/api/upi", tags=["UPI Fraud"])
app.include_router(community.router, prefix="/api/community", tags=["Community"])
app.include_router(audio.router, prefix="/api/audio", tags=["Audio"])
app.include_router(mutation.router, prefix="/api/mutation", tags=["Mutation"])
app.include_router(nexus.router, prefix="/api/nexus", tags=["Nexus Correlation"])

@app.get("/")
def root():
    return {"status": "Spectus running", "version": "3.0.0"}

@app.get("/health")
def health():
    return {"status": "healthy"}
