from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path


def _as_bool(value: str | None, default: bool = False) -> bool:
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


def _as_int(value: str | None, default: int) -> int:
    try:
        return int(value) if value is not None else default
    except ValueError:
        return default


@dataclass(frozen=True)
class Settings:
    """Runtime settings. Secrets are read only from the process environment."""

    app_username: str = ""
    app_password_hash: str = ""
    app_password: str = ""
    jwt_secret: str = ""
    jwt_expires_seconds: int = 24 * 60 * 60
    database_path: Path = Path("data/osint.db")
    execution_mode: str = "queue"  # queue | inline
    allow_active_scan: bool = False
    cache_ttl_seconds: int = 24 * 60 * 60
    module_timeout_seconds: int = 240
    http_timeout_seconds: int = 30
    http_trust_env: bool = False
    http_proxy_url: str = ""
    http_ca_bundle: str = ""
    max_results_per_module: int = 500
    max_upload_bytes: int = 25 * 1024 * 1024
    login_rate_limit: int = 5
    login_rate_window_seconds: int = 60
    cors_origins: tuple[str, ...] = ("http://localhost:3000", "http://127.0.0.1:3000")
    api_keys: dict[str, str] = field(default_factory=dict)
    binaries: dict[str, str] = field(default_factory=dict)
    whatsmyname_api_url: str = "https://api.whatsmyname.io"
    intelx_api_url: str = "https://2.intelx.io"
    spiderfoot_path: str = ""
    sherlock_timeout_seconds: int = 10
    sherlock_bellingcat_timeout_seconds: int = 30
    sherlock_bellingcat_nsfw: bool = False
    sherlock_hackers_arise_timeout_seconds: int = 30
    sherlock_proxy: str = ""
    sherlock_sites: tuple[str, ...] = ()
    company_search_radius_m: int = 5000
    company_search_limit: int = 50

    @classmethod
    def from_env(cls) -> Settings:
        api_key_names = {
            "whatsmyname": "WHATSMYNAME_API_KEY",
            "hibp": "HIBP_API_KEY",
            "intelx": "INTELX_API_KEY",
            "urlscan": "URLSCAN_API_KEY",
            "shodan": "SHODAN_API_KEY",
            "censys_id": "CENSYS_API_ID",
            "censys_secret": "CENSYS_API_SECRET",
            "abuseipdb": "ABUSEIPDB_API_KEY",
            "virustotal": "VIRUSTOTAL_API_KEY",
            "blockchair": "BLOCKCHAIR_API_KEY",
            "etherscan": "ETHERSCAN_API_KEY",
            "emailrep": "EMAILREP_API_KEY",
            "otx": "OTX_API_KEY",
            "greynoise": "GREYNOISE_API_KEY",
            "ipinfo": "IPINFO_API_KEY",
            "securitytrails": "SECURITYTRAILS_API_KEY",
            "numverify": "NUMVERIFY_API_KEY",
            "twilio_sid": "TWILIO_ACCOUNT_SID",
            "twilio_token": "TWILIO_AUTH_TOKEN",
            # Opcional: só aumenta o rate limit do módulo github_profile.
            "github": "GITHUB_TOKEN",
        }
        binary_names = {
            "maigret": "MAIGRET_BIN",
            "sherlock": "SHERLOCK_BIN",
            "sherlock_bellingcat": "SHERLOCK_BELLINGCAT_BIN",
            "sherlock_hackers_arise": "SHERLOCK_HACKERS_ARISE_BIN",
            "holehe": "HOLEHE_BIN",
            "theharvester": "THEHARVESTER_BIN",
            "subfinder": "SUBFINDER_BIN",
            "photon": "PHOTON_BIN",
            "nuclei": "NUCLEI_BIN",
            "trufflehog": "TRUFFLEHOG_BIN",
            "spiderfoot": "SPIDERFOOT_BIN",
            "exiftool": "EXIFTOOL_BIN",
            "assetfinder": "ASSETFINDER_BIN",
            "amass": "AMASS_BIN",
            "gau": "GAU_BIN",
            "httpx": "HTTPX_BIN",
            "phoneinfoga": "PHONEINFOGA_BIN",
        }
        origins = tuple(
            origin.strip()
            for origin in os.getenv(
                "CORS_ORIGINS", "http://localhost:3000,http://127.0.0.1:3000"
            ).split(",")
            if origin.strip()
        )
        return cls(
            app_username=os.getenv("APP_USERNAME", ""),
            app_password_hash=os.getenv("APP_PASSWORD_HASH", ""),
            app_password=os.getenv("APP_PASSWORD", ""),
            jwt_secret=os.getenv("JWT_SECRET", ""),
            jwt_expires_seconds=_as_int(os.getenv("JWT_EXPIRES_SECONDS"), 24 * 60 * 60),
            database_path=Path(os.getenv("DATABASE_PATH", "data/osint.db")),
            execution_mode=os.getenv("EXECUTION_MODE", "queue").strip().lower(),
            allow_active_scan=_as_bool(os.getenv("ALLOW_ACTIVE_SCAN"), False),
            cache_ttl_seconds=_as_int(os.getenv("CACHE_TTL_SECONDS"), 24 * 60 * 60),
            module_timeout_seconds=_as_int(os.getenv("MODULE_TIMEOUT_SECONDS"), 240),
            http_timeout_seconds=_as_int(os.getenv("HTTP_TIMEOUT_SECONDS"), 30),
            http_trust_env=_as_bool(os.getenv("HTTP_TRUST_ENV"), False),
            http_proxy_url=(
                os.getenv("HTTPS_PROXY") or os.getenv("HTTP_PROXY") or ""
                if _as_bool(os.getenv("HTTP_TRUST_ENV"), False)
                else ""
            ),
            http_ca_bundle=(
                os.getenv("SSL_CERT_FILE", "")
                if _as_bool(os.getenv("HTTP_TRUST_ENV"), False)
                else ""
            ),
            max_results_per_module=_as_int(os.getenv("MAX_RESULTS_PER_MODULE"), 500),
            max_upload_bytes=_as_int(os.getenv("MAX_UPLOAD_BYTES"), 25 * 1024 * 1024),
            login_rate_limit=_as_int(os.getenv("LOGIN_RATE_LIMIT"), 5),
            login_rate_window_seconds=_as_int(os.getenv("LOGIN_RATE_WINDOW_SECONDS"), 60),
            cors_origins=origins,
            api_keys={name: os.getenv(env, "") for name, env in api_key_names.items()},
            binaries={name: os.getenv(env, "") for name, env in binary_names.items()},
            whatsmyname_api_url=os.getenv(
                "WHATSMYNAME_API_URL", "https://api.whatsmyname.io"
            ).rstrip("/"),
            intelx_api_url=os.getenv("INTELX_API_URL", "https://2.intelx.io").rstrip("/"),
            spiderfoot_path=os.getenv("SPIDERFOOT_PATH", ""),
            sherlock_timeout_seconds=_as_int(os.getenv("SHERLOCK_TIMEOUT_SECONDS"), 10),
            sherlock_bellingcat_timeout_seconds=_as_int(
                os.getenv("SHERLOCK_BELLINGCAT_TIMEOUT_SECONDS"), 30
            ),
            sherlock_bellingcat_nsfw=_as_bool(
                os.getenv("SHERLOCK_BELLINGCAT_NSFW"), False
            ),
            sherlock_hackers_arise_timeout_seconds=_as_int(
                os.getenv("SHERLOCK_HACKERS_ARISE_TIMEOUT_SECONDS"), 30
            ),
            sherlock_proxy=os.getenv("SHERLOCK_PROXY", "").strip(),
            sherlock_sites=tuple(
                site.strip()
                for site in os.getenv("SHERLOCK_SITES", "").split(",")
                if site.strip()
            ),
            company_search_radius_m=max(
                500, min(50_000, _as_int(os.getenv("COMPANY_SEARCH_RADIUS_M"), 5000))
            ),
            company_search_limit=max(
                1, min(100, _as_int(os.getenv("COMPANY_SEARCH_LIMIT"), 50))
            ),
        )

    def api_key(self, name: str) -> str:
        return self.api_keys.get(name, "").strip()

    def binary_override(self, name: str) -> str:
        return self.binaries.get(name, "").strip()
