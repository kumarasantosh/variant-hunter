"""Shapes that LLM output must match before anything uses it."""

from typing import Literal, Self

from pydantic import BaseModel, ConfigDict, Field, model_validator


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Evidence(_Strict):
    file: str
    line: int = Field(ge=1)
    quote: str = Field(min_length=1)


class BugPattern(_Strict):
    root_cause: str
    sources: list[str]
    sinks: list[str]
    missing_check: str
    safe_patterns: list[str]


class RuleDraft(_Strict):
    """The pattern and its rule come back together: one call instead of two."""

    pattern: BugPattern
    rule_yaml: str | None
    decline_reason: str | None

    @model_validator(mode="after")
    def _one_or_the_other(self) -> Self:
        if (self.rule_yaml is None) == (self.decline_reason is None):
            raise ValueError("Give either rule_yaml or decline_reason")
        return self


class TriageResult(_Strict):
    verdict: Literal["likely", "unlikely", "needs_human"]
    attacker: Literal["remote", "file_author", "local_user", "administrator", "unknown"]
    attacker_input: Evidence | None
    file_operation: Evidence | None
    missing_check: Evidence | None
    boundary_crossed: Evidence | None
    entry_point: str | None
    reason: str = Field(min_length=1)


class ProofPlan(_Strict):
    """Python code for each case. BASE_DIR and CANARY_PATH are defined when it runs."""

    effect: Literal["read", "write"]
    entry_point: str = Field(min_length=1)
    normal_code: str = Field(min_length=1)
    attack_code: str = Field(min_length=1)
