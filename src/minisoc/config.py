from __future__ import annotations

import os
import secrets
from dataclasses import dataclass
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[2]


def _load_dotenv(path: Path) -> None:
    """Carga mínima de .env sin sobrescribir variables ya presentes."""
    if not path.is_file():
        return
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip().strip('"').strip("'")
        if key:
            os.environ.setdefault(key, value)


def _as_bool(value: str | None, default: bool = True) -> bool:
    if value is None:
        return default
    return value.strip().lower() not in {"0", "false", "no", "off", ""}


@dataclass
class Settings:
    data_dir: Path
    secret_key: str
    ai_base_url: str = "http://127.0.0.1:11434"
    ai_model: str = "qwen2.5:7b"
    ai_enabled: bool = True
    ai_timeout: float = 120.0
    ai_api_key: str | None = None
    session_hours: int = 12
    rules_file: Path | None = None

    @property
    def cases_dir(self) -> Path:
        return self.data_dir / "cases"

    @property
    def index_path(self) -> Path:
        return self.data_dir / "index.sqlite"

    @property
    def auth_path(self) -> Path:
        return self.data_dir / "auth.sqlite"

    def ensure_dirs(self) -> None:
        self.cases_dir.mkdir(parents=True, exist_ok=True)


def _ensure_secret(data_dir: Path) -> str:
    data_dir.mkdir(parents=True, exist_ok=True)
    key_file = data_dir / "secret.key"
    if key_file.is_file():
        value = key_file.read_text(encoding="utf-8").strip()
        if value:
            return value
    value = secrets.token_urlsafe(48)
    key_file.write_text(value + "\n", encoding="utf-8")
    try:
        os.chmod(key_file, 0o600)
    except OSError:
        pass
    return value


def load_settings(data_dir: str | Path | None = None) -> Settings:
    _load_dotenv(PROJECT_ROOT / ".env")
    _load_dotenv(Path.cwd() / ".env")
    raw_dir = data_dir or os.environ.get("MINISOC_DATA_DIR") or (PROJECT_ROOT / "var")
    resolved = Path(raw_dir).expanduser().resolve()
    resolved.mkdir(parents=True, exist_ok=True)
    secret = os.environ.get("MINISOC_SECRET_KEY") or _ensure_secret(resolved)
    model = os.environ.get("MINISOC_AI_MODEL") or "qwen2.5:7b"
    base_url = (os.environ.get("MINISOC_AI_BASE_URL") or "http://127.0.0.1:11434").rstrip("/")
    timeout = float(os.environ.get("MINISOC_AI_TIMEOUT") or "120")
    session_hours = int(os.environ.get("MINISOC_SESSION_HOURS") or "12")
    rules_file = os.environ.get("MINISOC_RULES_FILE")
    api_key = (os.environ.get("MINISOC_AI_API_KEY") or "").strip() or None
    settings = Settings(
        data_dir=resolved,
        secret_key=secret,
        ai_base_url=base_url,
        ai_model=model,
        ai_enabled=_as_bool(os.environ.get("MINISOC_AI_ENABLED"), True),
        ai_timeout=timeout,
        ai_api_key=api_key,
        session_hours=session_hours,
        rules_file=Path(rules_file).expanduser().resolve() if rules_file else None,
    )
    settings.ensure_dirs()
    return settings
