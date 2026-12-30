"""Proof plans for the fixture apps."""

from typing import Literal

from variant_hunter.models import ProofPlan

CLIENT = """
import io
from urllib.parse import urlencode
from {package} import create_app

def request(method, name, body=b""):
    seen = []
    environ = {{
        "REQUEST_METHOD": method,
        "QUERY_STRING": urlencode({{"name": name}}),
        "CONTENT_LENGTH": str(len(body)),
        "wsgi.input": io.BytesIO(body),
    }}
    data = b"".join(create_app(BASE_DIR)(environ, lambda status, headers: seen.append(status)))
    return seen[0], data
"""

CASES: dict[Literal["read", "write"], tuple[str, str]] = {
    "read": (
        "status, data = request('GET', 'hello.txt')\n"
        "assert status == '200 OK' and data == b'hello from base\\n', (status, data)\n",
        "print(request('GET', '../secret/canary.txt'))\n",
    ),
    "write": (
        "assert request('POST', 'new.txt', b'data')[0] == '200 OK'\n"
        "assert request('GET', 'new.txt')[1] == b'data'\n",
        "print(request('POST', '../escaped.txt', b'data'))\n",
    ),
}


def plan(
    package: str,
    effect: Literal["read", "write"] = "read",
    normal: str | None = None,
    attack: str | None = None,
) -> ProofPlan:
    """A valid plan for a fixture app, with either case replaceable."""
    client = CLIENT.format(package=package)
    default_normal, default_attack = CASES[effect]
    return ProofPlan(
        effect=effect,
        entry_point=f"{package}.create_app",
        normal_code=client + (default_normal if normal is None else normal),
        attack_code=client + (default_attack if attack is None else attack),
    )
