"""Backend settings, read from EVISEAL_* environment variables.

Every setting has a safe development default, so ``eviseal-server serve`` works
on a fresh clone with SQLite under ./var. Docker Compose overrides the database
URL and data directory. docs/setup.md lists each variable.

The database URL is a SecretStr because it carries the database password. Its
repr shows asterisks, so printing or logging the settings cannot leak it. Call
``get_secret_value()`` only where the engine is created.

Owner: Faisal Alhisan (@kwmx)
Design: docs/setup.md (environment variables), docs/security.md
"""

from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic import Field, SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict

from eviseal.core.records import Identifier

GIB = 1024**3
MIB = 1024**2


class Settings(BaseSettings):
    """All backend settings. Field names map to EVISEAL_<NAME> variables."""

    model_config = SettingsConfigDict(env_prefix="EVISEAL_", extra="ignore", frozen=True)

    database_url: SecretStr = SecretStr("sqlite:///var/eviseal.db")
    data_dir: Path = Path("var")
    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR"] = "INFO"

    # This server's name in the records it signs: the checkpoint issuer and,
    # from FAI-7, the manifest sender. Receivers list it in their policy.
    server_id: Identifier = "eviseal-central"
    # The sender's export policy version, signed into every manifest.
    export_policy_version: Identifier = "export-policy-1"

    # Signing keys (eviseal.server.signing). The passphrase file decrypts both
    # server keys. In Docker all three are Compose secrets under /run/secrets.
    system_key_file: Path | None = None
    checkpoint_key_file: Path | None = None
    key_passphrase_file: Path | None = None

    # Sign-in and sessions (task FAI-3, eviseal.server.services.identity).
    session_ttl_seconds: int = Field(default=8 * 3600, gt=0)
    # scrypt cost as a power of two: 17 means N = 2**17, OWASP's current minimum
    # with r = 8 and p = 1 (about 128 MiB per hash). 18 is the most allowed.
    # Tests lower it for speed.
    password_hash_cost: int = Field(default=17, ge=10, le=18)
    # Consecutive wrong passwords that lock an account, and for how long.
    login_max_failures: int = Field(default=5, gt=0)
    login_lockout_seconds: int = Field(default=15 * 60, gt=0)

    # Resumable uploads (task FAI-4, docs/uploads.md). Evidence images can be
    # many GiB, so the total limit is high and each chunk is bounded instead.
    upload_max_bytes: int = Field(default=64 * GIB, gt=0)
    upload_chunk_max_bytes: int = Field(default=64 * MIB, gt=0)
    upload_session_ttl_seconds: int = Field(default=24 * 3600, gt=0)
    # An upload token stops working after this long without use; each use
    # extends it, but never past the session that issued it.
    upload_token_idle_seconds: int = Field(default=600, gt=0)
    # Disk space that must stay free after every accepted upload is written in
    # full, so uploads can never fill the disk the database also uses.
    upload_free_space_margin_bytes: int = Field(default=1 * GIB, ge=0)

    # Largest request body any other endpoint accepts. Upload chunks use the
    # limit above instead.
    request_max_bytes: int = Field(default=1 * MIB, gt=0)

    # Browser origins allowed to call the API directly (needed for browser uploads).
    allowed_origins: list[str] = ["http://localhost:8501"]

    # Interactive API docs at /docs. Turn off for any shared deployment.
    api_docs_enabled: bool = True

    @property
    def evidence_dir(self) -> Path:
        """Root of the evidence store: originals, working copies and exports."""
        return self.data_dir / "evidence"

    @property
    def upload_dir(self) -> Path:
        """Staging area for unfinished uploads, kept apart from the originals."""
        return self.data_dir / "uploads"

    @property
    def handoff_dir(self) -> Path:
        """The simulated handoff folder: one subfolder per recipient for released ZIPs."""
        return self.data_dir / "handoff"

    @property
    def checkpoint_dir(self) -> Path:
        """Where exports publish case checkpoints, apart from the handoff folder."""
        return self.data_dir / "checkpoints"


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return the process-wide settings, read once from the environment."""
    return Settings()
