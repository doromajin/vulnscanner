"""The committed real-OSS labels and the single precision definition."""
import importlib.util
from pathlib import Path

_SPEC = importlib.util.spec_from_file_location(
    "precision", Path(__file__).resolve().parent.parent / "recall" / "real_world" / "precision.py")
precision = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(precision)


def test_wilson_interval_matches_known_value():
    lo, hi = precision.wilson(5, 29)
    assert abs(lo - 0.076) < 0.002 and abs(hi - 0.345) < 0.002


def test_wilson_empty_sample_is_uninformative():
    assert precision.wilson(0, 0) == (0.0, 1.0)


def test_strict_precision_excludes_dependency_and_untriaged():
    c = precision.count([{"verdict": v} for v in
                         ["TP", "FP", "HARDENING", "DEP_ADVISORY", "UNTRIAGED"]])
    p = precision.precision(c)["strict"]
    assert (p["tp"], p["n"]) == (1, 3)


def test_committed_labels_are_fully_triaged():
    s = precision.summarise(precision.load())
    assert s["total"].get("UNTRIAGED", 0) == 0
