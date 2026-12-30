"""Provider interface plus the rules every call follows: cache, budget, validation, logging."""

import hashlib
import json
import re
import threading
from collections.abc import Mapping
from contextlib import closing
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

from pydantic import BaseModel, ValidationError

from variant_hunter.config import LLMConfig
from variant_hunter.db import connect, now

_FENCE = re.compile(r"^\s*```(?:json)?\s*\n(.*)\n\s*```\s*$", re.DOTALL)
CHARS_PER_TOKEN = 3  # Low on purpose, so estimates come out high.


class LLMError(Exception):
    """The model could not give a usable answer."""


class InvalidAnswer(LLMError):
    """The answer did not match its schema, twice. The item needs a person."""


class BudgetExceeded(LLMError):
    """The next call could pass the spending limit for this run."""


class NeedsAnswer(LLMError):
    """The manual provider is waiting for someone to write the answer file."""


@dataclass(frozen=True)
class Request:
    stage: str
    system: str
    user: str
    schema: type[BaseModel]
    max_output_tokens: int

    def key(self, model: str) -> str:
        parts = [model, self.system, self.user, self.schema.model_json_schema()]
        return hashlib.sha256(json.dumps(parts, sort_keys=True).encode()).hexdigest()


@dataclass(frozen=True)
class Reply:
    text: str
    # None means the provider cannot measure tokens. It is never shown as zero cost.
    input_tokens: int | None
    output_tokens: int | None
    model: str


class Provider(Protocol):
    name: str
    model: str

    def complete(self, request: Request) -> Reply: ...


def load_prompt(name: str) -> str:
    return (Path(__file__).parent / "prompts" / f"{name}.md").read_text(encoding="utf-8")


def data_block(sections: Mapping[str, str]) -> str:
    """Wrap untrusted text in tags it cannot close, because the tag depends on the content."""
    joined = json.dumps(sections, sort_keys=True)
    mark = hashlib.sha256(joined.encode()).hexdigest()[:16]
    blocks = [
        f'<untrusted-{mark} name="{name}">\n{text}\n</untrusted-{mark}>'
        for name, text in sections.items()
    ]
    return "\n\n".join(blocks)


def _parse[T: BaseModel](text: str, schema: type[T]) -> T:
    match = _FENCE.match(text)
    return schema.model_validate_json(match[1] if match else text)


def _explain(error: ValidationError) -> str:
    details = error.errors(include_url=False, include_input=False, include_context=False)
    return json.dumps(details)


class LLM:
    """The only way stages talk to a model."""

    def __init__(self, provider: Provider, config: LLMConfig, db_path: Path, cache: Path) -> None:
        self.provider = provider
        self.config = config
        self.db_path = db_path
        self.cache = cache
        self.spent_usd = 0.0
        self._lock = threading.Lock()

    def cost(self, input_tokens: int, output_tokens: int) -> float:
        config = self.config
        return (
            input_tokens * config.input_usd_per_mtok + output_tokens * config.output_usd_per_mtok
        ) / 1_000_000

    def worst_cost(self, request: Request) -> float:
        size = len(request.system) + len(request.user)
        size += len(json.dumps(request.schema.model_json_schema()))
        return self.cost(size // CHARS_PER_TOKEN, request.max_output_tokens)

    def ask[T: BaseModel](
        self, stage: str, schema: type[T], instructions: str, data: Mapping[str, str]
    ) -> T:
        """Ask for one validated answer. Invalid data gets one retry, then InvalidAnswer."""
        user = data_block(data)
        problem = ""
        for _ in range(2):
            request = Request(
                stage=stage,
                system=instructions,
                user=user + problem,
                schema=schema,
                max_output_tokens=self.config.max_output_tokens,
            )
            reply = self._complete(request)
            try:
                return _parse(reply.text, schema)
            except ValidationError as error:
                details = error.errors(
                    include_url=False, include_input=False, include_context=False
                )
                problem = f"\n\nYour last answer was not valid: {json.dumps(details)}"
        raise InvalidAnswer(f"{stage}: the answer did not match its schema twice")

    def _complete(self, request: Request) -> Reply:
        key = request.key(self.provider.model)
        path = self.cache / f"{key}.json"
        if path.exists():
            return Reply(**json.loads(path.read_text(encoding="utf-8")))
        worst = self.worst_cost(request)
        with self._lock:
            if self.spent_usd + worst > self.config.run_budget_usd:
                raise BudgetExceeded(
                    f"This call could cost ${worst:.2f}, with ${self.spent_usd:.2f} already"
                    f" committed of ${self.config.run_budget_usd:.2f}"
                )
            self.spent_usd += worst  # Reserve it, so parallel calls cannot overspend together.
        actual = 0.0
        try:
            reply = self.provider.complete(request)
            actual = self.cost(reply.input_tokens or 0, reply.output_tokens or 0)
        finally:
            with self._lock:
                self.spent_usd += actual - worst
        self._record(request, reply, key)
        self.cache.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(vars(reply)), encoding="utf-8")
        return reply

    def _record(self, request: Request, reply: Reply, key: str) -> None:
        with closing(connect(self.db_path)) as conn:
            conn.execute(
                "INSERT INTO llm_call (stage, provider, model, prompt_hash, input_tokens,"
                " output_tokens, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
                (
                    request.stage,
                    self.provider.name,
                    reply.model,
                    key,
                    reply.input_tokens,
                    reply.output_tokens,
                    now(),
                ),
            )
