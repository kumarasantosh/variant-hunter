"""Shapes that LLM output must match before anything uses it."""

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class ProofPlan(_Strict):
    """Python code for each case. BASE_DIR and CANARY_PATH are defined when it runs."""

    effect: Literal["read", "write"]
    entry_point: str = Field(min_length=1)
    normal_code: str = Field(min_length=1)
    attack_code: str = Field(min_length=1)
