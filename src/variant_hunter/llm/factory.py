"""Builds the provider named in the configuration."""

from variant_hunter.config import Config
from variant_hunter.llm.base import LLM, LLMError, Provider
from variant_hunter.llm.claude import ClaudeProvider
from variant_hunter.llm.fake import FakeProvider
from variant_hunter.llm.manual import ManualProvider


def make_llm(config: Config) -> LLM:
    folder = config.data_dir / "llm"
    provider: Provider
    match config.llm.provider:
        case "fake":
            provider = FakeProvider()
        case "manual":
            provider = ManualProvider(folder, config.llm.model)
        case "claude":
            if not (config.llm.input_usd_per_mtok and config.llm.output_usd_per_mtok):
                raise LLMError("Set the token prices in config.toml, or the budget cannot work")
            provider = ClaudeProvider(config.llm.model)
        case other:
            raise LLMError(f"Unknown LLM provider: {other}")
    return LLM(provider, config.llm, config.db_path, folder / "cache")
