from variant_hunter import evaluate
from variant_hunter.evaluate import Flags, _best_vulnerable, score, wilson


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


def test_score_counts_detection_and_false_positives() -> None:
    flags = [
        Flags("g1", "a", vulnerable_hit=True, fixed_hit=False),
        Flags("g2", "b", vulnerable_hit=True, fixed_hit=True),
        Flags("g3", "c", vulnerable_hit=False, fixed_hit=False),
    ]
    card = score("learned", flags)
    assert card.detection.hits == 2 and card.detection.total == 3
    assert card.false_positive.hits == 1 and card.false_positive.total == 3
