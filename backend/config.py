from pydantic_settings import BaseSettings
from functools import lru_cache

class Settings(BaseSettings):
    groq_api_key: str = ""
    virustotal_api_key: str = ""
    whois_api_key: str = ""
    database_url: str = "sqlite:///./scamshield.db"
    chroma_persist_dir: str = "./data/chromadb"
    environment: str = "development"

    class Config:
        env_file = ".env"

@lru_cache()
def get_settings():
    return Settings()

settings = get_settings()
