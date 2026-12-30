#!/bin/sh
# Runs every check. Independent groups run side by side; exclusive tests run alone at the end.
cd "$(dirname "$0")/.." || exit 1
out=$(mktemp -d)
trap 'rm -rf "$out"' EXIT
uv sync --quiet --locked || exit 1

start() {
    name=$1
    shift
    { "$@" >"$out/$name.log" 2>&1; echo $? >"$out/$name.code"; } &
}
start format uv run ruff format --check .
start lint uv run ruff check .
start types uv run mypy
start unit uv run pytest -q -n 4 -p no:cacheprovider -m "not docker"
start prove uv run pytest -q -p no:cacheprovider tests/integration/test_prove.py
start sandbox uv run pytest -q -p no:cacheprovider -m "not exclusive" tests/integration/test_sandbox.py
wait
uv run pytest -q -p no:cacheprovider -m exclusive >"$out/exclusive.log" 2>&1
echo $? >"$out/exclusive.code"

failed=0
for name in format lint types unit prove sandbox exclusive; do
    code=$(cat "$out/$name.code")
    echo "[$name] exit $code: $(tail -1 "$out/$name.log")"
    if [ "$code" -ne 0 ]; then
        failed=1
        cat "$out/$name.log"
    fi
done
exit $failed
