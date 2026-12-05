from __future__ import annotations

import os
from pathlib import Path
from threading import RLock

from pydantic import Field
from pydantic_settings import (
    BaseSettings,
    PydanticBaseSettingsSource,
    SettingsConfigDict,
)

# Resolve .env relative to this file (config.py), not CWD, so it works
# regardless of where the backend process is started from.
_HERE = Path(__file__).resolve().parent


def _find_dotenv() -> str:
    """Walk up from this file to find the project root .env."""
    explicit = os.environ.get("OSPREY_ENV_FILE", "").strip()
    if explicit:
        return str(Path(explicit).resolve())
    # Native development and Docker must agree on the project settings file.
    # A stale backend/.env used to shadow the root file mounted by Compose.
    for parent in _HERE.parents:
        if (parent / "agent_core").is_dir() and (parent / "config").is_dir():
            return str(parent / ".env")
    current = _HERE
    for _ in range(10):
        candidate = current / ".env"
        if candidate.is_file():
            return str(candidate)
        current = current.parent
    return str(_HERE / ".env")


def get_dotenv_path() -> str:
    """Get the active .env path, respecting OSPREY_ENV_FILE if set dynamically."""
    explicit = os.environ.get("OSPREY_ENV_FILE", "").strip()
    if explicit:
        return str(Path(explicit).resolve())
    return _DOTENV


_DOTENV = _find_dotenv()
_DOTENV_WRITE_LOCK = RLock()


_BARE_MODEL_PROVIDERS: tuple[tuple[str, str], ...] = (
    ("gemini-", "google"),
    ("gpt-", "openai"),
    ("o1", "openai"),
    ("o3", "openai"),
    ("claude-", "anthropic"),
    ("deepseek-", "deepseek"),
    ("grok-", "xai"),
)


def model_provider(model: str) -> str:
    """Read a prefixed provider or resolve a supported bare model name."""
    name = model.strip().lower()
    if "/" in name:
        return name.split("/", 1)[0]
    return next((provider for prefix, provider in _BARE_MODEL_PROVIDERS if name.startswith(prefix)), "")


def set_dotenv_values(updates: dict[str, str]) -> str:
    """Persist key=value pairs into the project .env (create/update in place).

    Local-first, single-user: the person running the platform sets their own LLM
    key here (via the Settings surface). Returns the .env path written. Empty
    values are written as empty (explicit unset), not skipped.
    """
    with _DOTENV_WRITE_LOCK:
        path = _write_dotenv_values(updates)
        for key, value in updates.items():
            os.environ[key] = value
        return path


def _write_dotenv_values(updates: dict[str, str]) -> str:
    path = Path(get_dotenv_path())
    lines: list[str] = []
    if path.is_file():
        lines = path.read_text(encoding="utf-8").splitlines()
    # Quote values so spaces, #, quotes and backslashes round-trip through
    # python-dotenv. Replace duplicate definitions too: the last one wins.
    encoded = {key: "'" + value.replace("\\", "\\\\").replace("'", "\\'") + "'" for key, value in updates.items()}
    remaining = dict(encoded)
    out: list[str] = []
    for line in lines:
        stripped = line.strip()
        if stripped and not stripped.startswith("#") and "=" in stripped:
            key = stripped.split("=", 1)[0].strip()
            if key.startswith(("export ", "export\t")):
                key = key.split(None, 1)[1]
            if key in encoded:
                out.append(f"{key}={encoded[key]}")
                remaining.pop(key, None)
                continue
        out.append(line)
    for key, value in remaining.items():
        out.append(f"{key}={value}")
    path.write_text("\n".join(out).rstrip("\n") + "\n", encoding="utf-8")
    return str(path)


class LLMSettings(BaseSettings):
    """LLM provider configuration.

    Supported models follow the LiteLLM format:
      - groq/compound-mini, groq/llama-3.1-8b-instant (free)
      - deepseek/deepseek-chat (very cheap)
      - openai/gpt-4o
      - anthropic/claude-sonnet-4-20250514
      - gemini/gemini-3.5-flash (recommended)
      - ollama/llama3.1 (local, free)

    Full provider list: https://docs.litellm.ai/docs/providers
    """

    model_config = SettingsConfigDict(env_prefix="LLM_", env_file=_DOTENV, env_file_encoding="utf-8", extra="ignore")

    @classmethod
    def settings_customise_sources(
        cls,
        settings_cls: type[BaseSettings],
        init_settings: PydanticBaseSettingsSource,
        env_settings: PydanticBaseSettingsSource,
        dotenv_settings: PydanticBaseSettingsSource,
        file_secret_settings: PydanticBaseSettingsSource,
    ) -> tuple[PydanticBaseSettingsSource, ...]:
        """Prefer the live .env FILE over already-set process env vars.

        The default pydantic-settings order (env vars > dotenv file) is right
        for a plain process, but wrong for how this platform actually runs:
        docker-compose's `env_file:`/`environment:` bake LLM_MODEL/LLM_API_KEY
        into the backend container's os.environ once, at `docker compose up`/
        `restart` — after that, os.environ is frozen for the container's whole
        lifetime, while a person editing the project .env (the one surface
        this platform tells them to use — see set_dotenv_values below)
        expects that edit to take effect on the next call, matching how the
        CLI (a plain process, no container) already behaves. get_settings()
        is deliberately never cached specifically so a fresh instantiation
        picks up .env — but with the default source order, that fresh read
        was always shadowed by the stale baked-in env var, silently. Putting
        dotenv_settings before env_settings here means the live file wins,
        so both CLI and backend converge on one LLM identity read from one
        place, updated the same way. init_settings (explicit constructor
        kwargs, e.g. in tests) still wins over everything.
        """
        return (init_settings, dotenv_settings, env_settings, file_secret_settings)

    model: str = Field(default="<model-provider>/<model-name>", description="LiteLLM model identifier")
    api_key: str = Field(default="", description="API key for the LLM provider")
    api_base: str = Field(default="", description="Custom API base URL (for proxies, local models, etc.)")
    max_tokens: int = Field(default=4096, ge=1, le=128000, description="Max tokens per response")
    temperature: float = Field(default=0.1, ge=0.0, le=2.0, description="Sampling temperature")
    request_timeout: int = Field(default=300, ge=10, le=600, description="Request timeout in seconds")
    max_retries: int = Field(default=3, ge=0, le=10, description="Max retries on transient errors")
    max_agent_turns: int = Field(default=30, ge=1, le=200, description="Max LLM turns per agent run")
    tool_timeout: int = Field(
        default=900,
        ge=60,
        le=3600,
        description="Max seconds per tool run (nmap, amass, gau, etc.)",
    )


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=_DOTENV, env_file_encoding="utf-8", extra="ignore")

    environment: str = "development"
    database_url: str = "postgresql+psycopg://pentest:pentest@localhost:5432/pentest"
    temporal_address: str = "localhost:7233"
    llm: LLMSettings = Field(default_factory=LLMSettings)

    # Condensed skills in commander context (overview + shared only).
    slim_context_skills: bool = Field(
        default=True,
        description="Load phase-overview + shared skills instead of full skill dump",
    )
    # Learned-skills tier: let the LLM PROPOSE a new operator-local skill (gated by
    # human approval, stored git-ignored in skills/learned/). On by default.
    enable_learned_skills: bool = Field(
        default=True,
        description="Enable platform_propose_skill + the operator-approved learned-skills tier",
    )
    # Write→run scripts (python/bash) inside Kali.
    enable_platform_script: bool = Field(
        default=True,
        description="Enable POST /api/v1/mcp/script for adaptive script execution",
    )
    enable_script_pip_install: bool = Field(
        default=True,
        description="Allow gated pip install --user for script dependencies",
    )
    enable_script_apt_install: bool = Field(
        default=True,
        description="Allow gated apt-get install from a small allowlist",
    )
    # Unrestricted raw bash for platform_shell (loops, ;, &&, $(), redirects) —
    # same capability as a raw shell, executed inside the Kali
    # container as mcpuser. Set false to fall back to the allowlisted argv mode.
    enable_unrestricted_shell: bool = Field(
        default=True,
        description="platform_shell runs raw bash -c (no allowlist/metachar ban)",
    )


# Not cached — always reads .env fresh so config changes are picked up
# immediately without needing to restart the backend.
def get_settings() -> Settings:
    return Settings()


def reload_settings() -> Settings:
    return get_settings()


def validate_model_setting(value: str | None) -> str | None:
    if value is not None and any(char in value for char in ("\r", "\n", "\x00")):
        raise ValueError("Settings must contain a single line")
    return value


def update_model_settings(
    *, model: str | None = None, api_key: str | None = None, api_base: str | None = None,
) -> None:
    """Keep a saved key scoped to its configured provider and API destination."""
    for value in (model, api_key, api_base):
        validate_model_setting(value)
    with _DOTENV_WRITE_LOCK:
        current = get_settings().llm
        changes: dict[str, str] = {}
        if model is not None:
            changes["LLM_MODEL"] = model.strip()
            if model_provider(model) != model_provider(current.model):
                changes.update(LLM_API_KEY="", LLM_API_BASE="")
        if api_base is not None:
            base = api_base.strip()
            changes["LLM_API_BASE"] = base
            if base.rstrip("/") != current.api_base.strip().rstrip("/"):
                changes["LLM_API_KEY"] = ""
        if api_key is not None:
            changes["LLM_API_KEY"] = api_key.strip().removeprefix("\ufeff").strip()
        if changes:
            set_dotenv_values(changes)
