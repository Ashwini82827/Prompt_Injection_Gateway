
import os
from dotenv import load_dotenv

load_dotenv()

BASE_DIR = os.path.dirname(os.path.abspath(__file__))


class Config:
    """Central configuration for Prompt Injection Security Gateway."""

    # Flask settings
    SECRET_KEY = os.getenv("SECRET_KEY", "change-this-secret")
    FLASK_ENV = os.getenv("FLASK_ENV", "development")
    DEBUG = os.getenv("FLASK_DEBUG", "1") == "1"
    PORT = int(os.getenv("GATEWAY_PORT", "5000"))

    # Gateway API Security
    GATEWAY_API_KEY = os.getenv("GATEWAY_API_KEY", "")
    RATE_LIMIT_PER_MINUTE = int(os.getenv("RATE_LIMIT_PER_MINUTE", "60"))

    # Gemini Configuration
    GEMINI_API_KEY = os.getenv("GEMINI_API_KEY", "").strip()
    GEMINI_MODEL = os.getenv("GEMINI_MODEL", "gemini-3.6-flash")

    # Oracle Configuration
    ORACLE_USER = os.getenv("ORACLE_USER", "system").strip()
    ORACLE_PASSWORD = os.getenv("ORACLE_PASSWORD", "").strip()
    ORACLE_HOST = os.getenv("ORACLE_HOST", "localhost").strip()
    ORACLE_PORT = int(os.getenv("ORACLE_PORT", "1521"))
    ORACLE_SERVICE_NAME = os.getenv("ORACLE_SERVICE_NAME", "XE").strip()
    ORACLE_DSN = os.getenv("ORACLE_DSN", "").strip()

    # File Upload Security
    UPLOAD_FOLDER = os.path.join(BASE_DIR, "temp_uploads")
    MAX_CONTENT_LENGTH = 16 * 1024 * 1024  # 16 MB
    MAX_EXTRACTED_TEXT_CHARS = 100000

    ALLOWED_EXTENSIONS = {
        "pdf",
        "docx",
        "txt",
        "csv",
        "png",
        "jpg",
        "jpeg"
    }

    # Security Thresholds
    THRESHOLD_ALLOW_MAX = int(os.getenv("THRESHOLD_ALLOW_MAX", "30"))
    THRESHOLD_FLAG_MAX = int(os.getenv("THRESHOLD_FLAG_MAX", "70"))
    THRESHOLD_BLOCK_MIN = int(os.getenv("THRESHOLD_BLOCK_MIN", "71"))

    # Policy
    AUTO_APPROVE_FLAGGED = os.getenv(
        "AUTO_APPROVE_FLAGGED", "false"
    ).lower() in ("true", "1", "yes")

    # Privacy
    PRIVACY_LOG_FULL_PROMPT = os.getenv(
        "PRIVACY_LOG_FULL_PROMPT", "true"
    ).lower() in ("true", "1", "yes")

    @classmethod
    def get_oracle_dsn(cls):
        if cls.ORACLE_DSN:
            return cls.ORACLE_DSN
        return f"{cls.ORACLE_HOST}:{cls.ORACLE_PORT}/{cls.ORACLE_SERVICE_NAME}"

    @classmethod
    def get_safe_config(cls):
        key = cls.GEMINI_API_KEY

        return {
            "gemini_api_key_set": bool(key),
            "gemini_api_key_masked": (
                key[:4] + "..." + key[-4:]
                if len(key) > 8 else
                "Configured" if key else "Not Set"
            ),
            "gemini_model": cls.GEMINI_MODEL,
            "oracle_user": cls.ORACLE_USER,
            "oracle_host": cls.ORACLE_HOST,
            "oracle_port": cls.ORACLE_PORT,
            "oracle_service_name": cls.ORACLE_SERVICE_NAME,
            "oracle_dsn": cls.get_oracle_dsn(),
            "threshold_allow_max": cls.THRESHOLD_ALLOW_MAX,
            "threshold_flag_max": cls.THRESHOLD_FLAG_MAX,
            "threshold_block_min": cls.THRESHOLD_BLOCK_MIN,
            "auto_approve_flagged": cls.AUTO_APPROVE_FLAGGED,
            "privacy_log_full_prompt": cls.PRIVACY_LOG_FULL_PROMPT,
            "rate_limit_per_minute": cls.RATE_LIMIT_PER_MINUTE,
            "max_upload_size_mb": cls.MAX_CONTENT_LENGTH // (1024 * 1024),
            "allowed_file_extensions": sorted(cls.ALLOWED_EXTENSIONS)
        }
