"""Finding states and the rules for moving between them."""

from dataclasses import dataclass
from enum import StrEnum


class State(StrEnum):
    CANDIDATE = "candidate"
    LIKELY = "likely"
    PROVEN = "proven"
    PATCHED = "patched"
    APPROVED = "approved"
    REPORTED = "reported"
    FIXED = "fixed"
    REJECTED = "rejected"
    INCONCLUSIVE = "inconclusive"
    PATCH_FAILED = "patch_failed"


class ActorKind(StrEnum):
    TOOL = "tool"
    HUMAN = "human"


@dataclass(frozen=True)
class Actor:
    kind: ActorKind
    name: str


TOOL = Actor(ActorKind.TOOL, "variant-hunter")

_S = State
_TOOL_MOVES: dict[State, frozenset[State]] = {
    _S.CANDIDATE: frozenset({_S.LIKELY, _S.REJECTED}),
    _S.LIKELY: frozenset({_S.PROVEN, _S.INCONCLUSIVE}),
    _S.INCONCLUSIVE: frozenset({_S.PROVEN}),
    _S.PROVEN: frozenset({_S.PATCHED, _S.PATCH_FAILED}),
    _S.PATCH_FAILED: frozenset({_S.PATCHED}),
}
_HUMAN_MOVES: dict[State, frozenset[State]] = {
    _S.CANDIDATE: frozenset({_S.LIKELY, _S.REJECTED}),
    _S.LIKELY: frozenset({_S.REJECTED}),
    _S.INCONCLUSIVE: frozenset({_S.LIKELY, _S.REJECTED}),
    _S.PROVEN: frozenset({_S.APPROVED, _S.REJECTED}),
    _S.PATCHED: frozenset({_S.APPROVED, _S.REJECTED}),
    _S.PATCH_FAILED: frozenset({_S.APPROVED, _S.REJECTED}),
    _S.APPROVED: frozenset({_S.REPORTED, _S.REJECTED}),
    _S.REPORTED: frozenset({_S.FIXED}),
    _S.REJECTED: frozenset({_S.CANDIDATE}),
}


class InvalidTransition(Exception):
    """The requested state change is not allowed for this actor."""


def allowed_moves(state: State, kind: ActorKind) -> frozenset[State]:
    moves = _HUMAN_MOVES if kind is ActorKind.HUMAN else _TOOL_MOVES
    return moves.get(state, frozenset())


def check_transition(old: State, new: State, actor: Actor, reason: str) -> None:
    if not reason.strip():
        raise InvalidTransition("Every state change needs a reason")
    if not actor.name.strip():
        raise InvalidTransition("Every state change needs a named actor")
    if new not in allowed_moves(old, actor.kind):
        raise InvalidTransition(f"{actor.kind} may not move a finding from {old} to {new}")
