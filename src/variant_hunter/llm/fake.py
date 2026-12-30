"""A provider for tests. It makes no network calls."""

from collections.abc import Callable, Sequence

from variant_hunter.llm.base import LLMError, Reply, Request


class FakeProvider:
    name = "fake"
    model = "fake"

    def __init__(self, answers: Sequence[str] | Callable[[Request], str] = ()) -> None:
        self.answers = answers if callable(answers) else list(answers)
        self.requests: list[Request] = []

    def complete(self, request: Request) -> Reply:
        self.requests.append(request)
        if callable(self.answers):
            text = self.answers(request)
        elif self.answers:
            text = self.answers.pop(0)
        else:
            raise LLMError("The fake provider has no answer. Set [llm] provider in config.toml")
        return Reply(text, len(request.system + request.user) // 4, len(text) // 4, self.model)
