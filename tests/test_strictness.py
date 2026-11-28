import pytest

from ksre.drift import AGREE, LESS_STRICT, STRICTER, compare


@pytest.mark.parametrize(
    ("declared", "verdict", "outcome"),
    [
        # less strict: max(C) < min(D)
        (["destructive"], ["read"], LESS_STRICT),
        (["write", "destructive"], ["read"], LESS_STRICT),
        (["destructive"], ["read", "write"], LESS_STRICT),
        # stricter: min(C) > max(D)
        (["read"], ["write", "destructive"], STRICTER),
        (["read"], ["destructive"], STRICTER),
        (["write"], ["destructive"], STRICTER),
        # agree: the ranges touch or overlap
        (["read"], ["read"], AGREE),
        (["write", "destructive"], ["write", "destructive"], AGREE),
        (["destructive"], ["write", "destructive"], AGREE),
        (["read", "write"], ["write"], AGREE),
        (["write"], ["read", "destructive"], AGREE),
    ],
)
def test_compare(declared, verdict, outcome):
    assert compare(declared, verdict) == outcome
