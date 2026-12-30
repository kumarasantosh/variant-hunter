"""Answers come from files, written by a person or by an assistant that has no API key here.

Each question is saved as <key>.json next to a readable <key>.md. The answer goes in
answers/<key>.json. Every check after this point is the same as for an API model.
"""

import json
from pathlib import Path

from variant_hunter.llm.base import NeedsAnswer, Reply, Request


class ManualProvider:
    name = "manual"

    def __init__(self, folder: Path, model: str) -> None:
        self.folder = folder
        # Say who answered. This label is stored with every call and shown in results.
        self.model = model or "unnamed-manual"

    def complete(self, request: Request) -> Reply:
        key = request.key(self.model)
        answer = self.folder / "answers" / f"{key}.json"
        if answer.exists():
            return Reply(answer.read_text(encoding="utf-8"), None, None, self.model)
        questions = self.folder / "questions" / request.stage
        questions.mkdir(parents=True, exist_ok=True)
        schema = json.dumps(request.schema.model_json_schema(), indent=2)
        (questions / f"{key}.md").write_text(
            f"# Instructions\n\n{request.system}\n\n# Input\n\n{request.user}\n\n"
            f"# Answer schema\n\n{schema}\n",
            encoding="utf-8",
        )
        raise NeedsAnswer(f"Write the answer to {answer}")
