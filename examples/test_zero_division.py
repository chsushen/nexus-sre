from service import compute_ratio


def test_zero_denominator_does_not_crash():
    assert compute_ratio(1, 0) == 0.0
