"""findings.csv must not let event-derived text run as a spreadsheet formula."""

import pytest

from windanal.export import csv_safe


@pytest.mark.parametrize("value", ['=HYPERLINK("http://x","y")', "+1+1", "-2+3", "@SUM(A1)", "\tcmd", "\rcmd"])
def test_formula_prefixes_are_neutralised(value):
    assert csv_safe(value) == "'" + value


@pytest.mark.parametrize(("value", "expected"), [("normal text", "normal text"), ("a=b", "a=b"), (None, ""), ("", "")])
def test_other_values_are_unchanged(value, expected):
    assert csv_safe(value) == expected
