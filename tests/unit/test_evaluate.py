from variant_hunter import evaluate
from variant_hunter.corpus import CorpusError
from variant_hunter.evaluate import Flags, Target, _best_vulnerable, at_bug, score, wilson
from variant_hunter.scan import Candidate


def test_wilson_bounds_a_perfect_small_sample() -> None:
    band = wilson(5, 5)
    assert band.rate == 1.0
    assert band.low < 1.0  # five of five is not certainty
    assert band.high == 1.0


def test_wilson_is_empty_for_no_data() -> None:
    band = wilson(0, 0)
    assert band == evaluate.Band(0.0, 0.0, 0.0, 0, 0)


def test_best_vulnerable_picks_the_highest_in_range() -> None:
    versions = ["1.0.0", "1.2.0", "1.3.0", "1.3.8", "2.0.0b1"]
    assert _best_vulnerable(versions, "< 1.3.8", "1.3.8") == "1.3.0"


def test_best_vulnerable_skips_prereleases_and_the_fixed_version() -> None:
    assert _best_vulnerable(["0.15.0", "0.14.4", "0.16.0rc1"], "<= 0.14.4", "0.15.0") == "0.14.4"


def test_best_vulnerable_returns_none_when_nothing_matches() -> None:
    assert _best_vulnerable(["2.0.0", "2.1.0"], "< 1.0.0", "1.0.0") is None


def test_score_separates_finding_from_telling_apart() -> None:
    flags = [
        Flags("g1", "a", vulnerable_hit=True, fixed_hit=False),
        Flags("g2", "b", vulnerable_hit=True, fixed_hit=True),
        Flags("g3", "c", vulnerable_hit=False, fixed_hit=False, elsewhere=7),
    ]
    card = score("learned", flags)
    assert (card.detection.hits, card.still_flagged.hits, card.separated.hits) == (2, 1, 1)
    assert card.detection.total == 3


def _candidate(file: str, function: str) -> Candidate:
    return Candidate("r", file, 3, function, "open(p)", "fp")


def test_a_match_counts_only_in_a_function_the_fix_changed() -> None:
    places = {("src/pkg/store.py", "Store.read")}
    assert at_bug(_candidate("src/pkg/store.py", "Store.read"), places)
    assert at_bug(_candidate("pkg/store.py", "Store.read"), places)  # the archive dropped src/
    assert not at_bug(_candidate("src/pkg/store.py", "Store.write"), places)
    assert not at_bug(_candidate("src/pkg/other.py", "Store.read"), places)
    assert not at_bug(_candidate("restore.py", "Store.read"), places)


def test_a_failed_target_counts_for_neither_rule_set() -> None:
    def run(rules: str, target: Target) -> Flags:
        if target.package == "bad" and rules == "baseline":
            raise CorpusError("no_source_archive")
        return Flags(target.advisory_id, target.package, True, False)

    chosen = [Target("g1", "good", "1", "2"), Target("g2", "bad", "1", "2")]
    learned, baseline, skips = evaluate.evaluate_all(run, "learned", "baseline", chosen)
    assert [f.package for f in learned] == [f.package for f in baseline] == ["good"]
    assert skips == ["bad (g2): no_source_archive"]
