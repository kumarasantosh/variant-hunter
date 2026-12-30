from pathlib import Path

import pytest

from variant_hunter.config import Config, ConfigError, load_config


def test_example_config_is_valid() -> None:
    config = load_config(Path("config.example.toml"))
    assert config.sandbox.docker_context == "colima-vh"
    assert config.llm.provider != "claude"  # Paid calls are always a deliberate choice.


def test_defaults_when_no_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("VH_CONFIG", raising=False)
    assert load_config() == Config()


def test_missing_explicit_file_is_an_error(tmp_path: Path) -> None:
    with pytest.raises(ConfigError, match="not found"):
        load_config(tmp_path / "nope.toml")


@pytest.mark.parametrize("text", ["[sandbox]\nmemry = '1g'", "not toml", "[sandbox]\npids = 0"])
def test_bad_config_is_rejected(tmp_path: Path, text: str) -> None:
    path = tmp_path / "config.toml"
    path.write_text(text)
    with pytest.raises(ConfigError, match="Invalid configuration"):
        load_config(path)
