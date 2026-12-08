import os
from pathlib import Path
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    APP_NAME: str = "Nexus-SRE"
    APP_VERSION: str = "1.0.0"
    DEBUG: bool = False

    # Server Configuration
    BACKEND_HOST: str = "0.0.0.0"
    BACKEND_PORT: int = 8000
    FRONTEND_PORT: int = 8501

    # Security & Auth
    AUTH_TOKEN: str = "nexus-sre-enterprise-secret"
    REQUIRE_AUTH: bool = False

    # LLM Provider Configuration
    # Only "local" (rule-based, no LLM) is implemented. Other provider names are
    # accepted here but not used anywhere yet.
    LLM_PROVIDER: str = "local"
    OLLAMA_BASE_URL: str = "http://localhost:11434"
    OLLAMA_MODEL: str = "deepseek-coder:6.7b"
    VLLM_BASE_URL: str = "http://localhost:8000/v1"
    OPENAI_API_KEY: str = ""
    OPENAI_MODEL: str = "gpt-4o"
    ANTHROPIC_API_KEY: str = ""
    ANTHROPIC_MODEL: str = "claude-3-5-sonnet-20241022"
    GEMINI_API_KEY: str = ""

    # Sandboxing Limits
    SANDBOX_TIMEOUT_SECONDS: int = 8
    SANDBOX_MAX_MEMORY_MB: int = 512
    SANDBOX_ALLOW_NETWORK: bool = False

    # Persistence
    BASE_DIR: Path = Path(__file__).resolve().parent.parent.parent
    CHROMA_PERSIST_DIR: str = str(Path(__file__).resolve().parent.parent.parent / "data" / "chromadb")
    CHROMA_SERVER_HOST: str | None = None
    CHROMA_SERVER_PORT: int = 8000
    INCIDENTS_STORE_PATH: str = str(Path(__file__).resolve().parent.parent.parent / "data" / "incidents.json")

    # Logging
    LOG_LEVEL: str = "INFO"
    STRUCTURED_LOGGING: bool = True

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    def ensure_directories(self) -> None:
        os.makedirs(self.CHROMA_PERSIST_DIR, exist_ok=True)
        os.makedirs(Path(self.INCIDENTS_STORE_PATH).parent, exist_ok=True)


settings = Settings()
settings.ensure_directories()
