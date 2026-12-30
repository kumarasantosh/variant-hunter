"""Typed settings, read from config.toml. Unknown keys are errors, so typos are not ignored."""

import os
import tomllib
from pathlib import Path

from pydantic import BaseModel, ConfigDict, Field, ValidationError

CONFIG_ENV = "VH_CONFIG"
DEFAULT_CONFIG = Path("config.toml")


class ConfigError(Exception):
    """The configuration file is missing or invalid."""


class _Section(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class SandboxConfig(_Section):
    # An explicit context stops target code running on whichever Docker happens to be active.
    docker_context: str | None = None
    base_image: str = "variant-hunter/base:py313"
    memory: str = "512m"
    cpus: float = Field(default=1.0, gt=0)
    pids: int = Field(default=128, gt=0)
    work_size: str = "64m"
    run_timeout_s: float = Field(default=30.0, gt=0)
    build_timeout_s: float = Field(default=300.0, gt=0)
    output_limit_bytes: int = Field(default=1_000_000, gt=0)


class LLMConfig(_Section):
    provider: str = "fake"
    model: str = ""
    max_output_tokens: int = Field(default=8000, gt=0)
    run_budget_usd: float = Field(default=5.0, ge=0)
    input_usd_per_mtok: float = Field(default=0.0, ge=0)
    output_usd_per_mtok: float = Field(default=0.0, ge=0)


class Config(_Section):
    data_dir: Path = Path("data")
    findings_dir: Path = Path("findings")
    sandbox: SandboxConfig = SandboxConfig()
    llm: LLMConfig = LLMConfig()

    @property
    def db_path(self) -> Path:
        return self.data_dir / "variant_hunter.db"


def load_config(path: Path | None = None) -> Config:
    """Load settings. Defaults apply only when no file was asked for and none exists."""
    explicit = path or (Path(os.environ[CONFIG_ENV]) if os.environ.get(CONFIG_ENV) else None)
    target = explicit or DEFAULT_CONFIG
    if not target.exists():
        if explicit is not None:
            raise ConfigError(f"Configuration file not found: {target}")
        return Config()
    try:
        return Config.model_validate(tomllib.loads(target.read_text(encoding="utf-8")))
    except (tomllib.TOMLDecodeError, ValidationError, UnicodeDecodeError) as error:
        raise ConfigError(f"Invalid configuration in {target}: {error}") from error
