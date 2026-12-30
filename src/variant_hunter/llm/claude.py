"""Claude through the official SDK. Credentials come from the environment, never from config."""

import anthropic

from variant_hunter.llm.base import LLMError, Reply, Request


class ClaudeProvider:
    name = "claude"

    def __init__(self, model: str, client: anthropic.Anthropic | None = None) -> None:
        if not model:
            raise LLMError("Set [llm] model in config.toml")
        self.model = model
        self._client = client or anthropic.Anthropic()

    def complete(self, request: Request) -> Reply:
        try:
            message = self._client.beta.messages.create(
                model=self.model,
                max_tokens=request.max_output_tokens,
                # The instructions repeat across items, so they are worth caching.
                system=[
                    {
                        "type": "text",
                        "text": request.system,
                        "cache_control": {"type": "ephemeral"},
                    }
                ],
                messages=[{"role": "user", "content": request.user}],
                output_config={
                    "effort": "medium",
                    "format": {
                        "type": "json_schema",
                        "schema": anthropic.transform_schema(request.schema),
                    },
                },
                # Security code can trip a safety filter. This lets another model finish the call.
                betas=["server-side-fallback-2026-07-01"],
                fallbacks="default",
            )
        except anthropic.APIError as error:
            raise LLMError(f"The Claude API call failed: {error}") from error
        if message.stop_reason != "end_turn":
            raise LLMError(f"Claude gave no usable answer: {message.stop_reason}")
        text = next((b.text for b in reversed(message.content) if b.type == "text"), "")
        usage = message.usage
        # Cached tokens are counted at full price, so the reported cost is never too low.
        read = usage.cache_read_input_tokens or 0
        written = usage.cache_creation_input_tokens or 0
        return Reply(text, usage.input_tokens + read + written, usage.output_tokens, message.model)
