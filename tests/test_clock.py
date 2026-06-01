import pytest

from burb import clock


def test_parse_window_units():
    assert clock.parse_window("30s") == 30
    assert clock.parse_window("5m") == 300
    assert clock.parse_window("1h") == 3600
    assert clock.parse_window("2d") == 172800
    assert clock.parse_window("45") == 45  # bare = seconds


@pytest.mark.parametrize("bad", ["", "0s", "-1h", "abc", "1x"])
def test_parse_window_invalid(bad):
    with pytest.raises(ValueError):
        clock.parse_window(bad)


def test_current_epoch():
    assert clock.current_epoch(0, 100) == 0
    assert clock.current_epoch(99, 100) == 0
    assert clock.current_epoch(100, 100) == 1
    assert clock.current_epoch(250, 100) == 2


def test_within_period():
    assert clock.within_period(50, None, None)
    assert clock.within_period(50, 10, 100)
    assert clock.within_period(10, 10, 100)   # inclusive
    assert clock.within_period(100, 10, 100)  # inclusive
    assert not clock.within_period(9, 10, 100)
    assert not clock.within_period(101, 10, 100)


def test_resolve_now_override():
    assert clock.resolve_now(12345) == 12345
    assert clock.resolve_now(None) > 0
