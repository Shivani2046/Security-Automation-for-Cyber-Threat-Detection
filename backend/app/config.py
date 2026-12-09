import os
from dotenv import load_dotenv

load_dotenv()


def _bool(name: str, default: bool) -> bool:
    return os.getenv(name, str(default)).strip().lower() in ("1", "true", "yes", "on")


class Settings:
    MONGO_URI = os.getenv("MONGO_URI", "mongodb://localhost:27017")
    MONGO_DB = os.getenv("MONGO_DB", "threatshield")
    JWT_SECRET = os.getenv("JWT_SECRET", "dev-secret-change-me")
    JWT_EXPIRE_MIN = int(os.getenv("JWT_EXPIRE_MIN", "720"))
    FRONTEND_URL = os.getenv("FRONTEND_URL", "http://localhost:5173")
    DEMO_MODE = os.getenv("DEMO_MODE", "auto").strip().lower()

    VIRUSTOTAL_API_KEY = os.getenv("VIRUSTOTAL_API_KEY", "").strip()
    SANDBOX_URL = os.getenv("SANDBOX_URL", "").strip()
    PHONE_REPUTATION_API_URL = os.getenv("PHONE_REPUTATION_API_URL", "").strip()
    PHONE_REPUTATION_API_KEY = os.getenv("PHONE_REPUTATION_API_KEY", "").strip()

    SHUFFLE_WEBHOOK_URL = os.getenv("SHUFFLE_WEBHOOK_URL", "").strip()
    WAZUH_ALERT_LOG = os.getenv("WAZUH_ALERT_LOG", "logs/threatshield_alerts.json")

    MAX_UPLOAD_MB = int(os.getenv("MAX_UPLOAD_MB", "32"))
    ENABLE_NETWORK_CHECKS = _bool("ENABLE_NETWORK_CHECKS", True)
    HANDOFF_TOKEN = os.getenv("HANDOFF_TOKEN", "").strip()

    @property
    def vt_live(self) -> bool:
        if self.DEMO_MODE == "on":
            return False
        return bool(self.VIRUSTOTAL_API_KEY)

    @property
    def mode(self) -> str:
        if self.DEMO_MODE == "on":
            return "demo"
        if self.DEMO_MODE == "off":
            return "live"
        return "live" if self.VIRUSTOTAL_API_KEY else "demo"


settings = Settings()
