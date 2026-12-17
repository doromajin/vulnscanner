"""False-positive types found by the second-rater check (mealie / huginn), each with TP counterparts."""
import pytest

from vulnscanner.analyzers.ast_js import _is_redos_pattern
from vulnscanner.analyzers.csrf import CSRFAnalyzer
from vulnscanner.analyzers.redos_shapes import is_delimited_repetition


# ---- ReDoS: a literal delimiter the inner class cannot match makes every iteration unambiguous ------------------
@pytest.mark.parametrize("pattern", [
    r"^(([a-zA-Z\-0-9]+\.)+[a-zA-Z]{2,})$",     # domain labels
    r"^[^@]+(\.[^.@]+)*@x$",                    # dotted local part, class excludes the dot
    r"^([^/]+/)+end$",                          # path segments
    r"^(\w+,)+x$",                              # \w cannot match the comma
    r"^(\.\w+)*$",                              # delimiter first
    r"^([0-9]+;)*$",
])
def test_delimited_repetition_is_not_redos(pattern):
    assert _is_redos_pattern(pattern) is None


@pytest.mark.parametrize("pattern", [
    r"^(a+)+$",                                 # classic
    r"^([a-z]+)*$",
    r"^([a-z.]+\.)+x$",                         # the class can match the delimiter: ambiguous split
    r"^([^x]+\.)+$",                            # negated class still matches '.'
    r"^(.+\.)+$",                               # '.' matches the delimiter
    r"^(\w+\w)+$",                              # no delimiter at all
    r"^(a*b*)+$",
])
def test_ambiguous_repetition_is_still_redos(pattern):
    assert _is_redos_pattern(pattern) is not None


def test_unsafe_group_after_a_safe_one_is_found():
    # the first nested group is delimited (safe), the second one is not
    assert _is_redos_pattern(r"^([a-z]+\.)+(b+)+$") is not None


@pytest.mark.parametrize("group,expected", [
    (r"([a-z]+\.)+", True), (r"(?:[a-z]+\.)*", True), (r"(\.[a-z]+)+", True), (r"([a-z.]+\.)+", False),
    (r"(a+b+)+", False), (r"(a|b)+", False), (r"([a-z]+[\p{L}])+", False), (r"([a-z]+\d?)+", False),
])
def test_is_delimited_repetition(group, expected):
    assert is_delimited_repetition(group) is expected


# ---- CSRF-005: skipping the token check on a controller that also skips authentication ------------------------
def _csrf005(src):
    return [f for f in CSRFAnalyzer().analyze("app/controllers/hooks_controller.rb", src) if f.rule_id == "CSRF-005"]


def test_webhook_controller_without_authentication_is_not_reported():
    src = ("class WebRequestsController < ApplicationController\n"
           "  skip_before_action :verify_authenticity_token\n"
           "  skip_before_action :authenticate_user!\n"
           "end\n")
    assert _csrf005(src) == []


def test_session_authenticated_controller_is_still_reported():
    src = ("class PostsController < ApplicationController\n"
           "  skip_before_action :verify_authenticity_token\n"
           "  before_action :authenticate_user!\n"
           "end\n")
    assert len(_csrf005(src)) == 1


def test_skip_with_different_scope_is_still_reported():
    src = ("class PostsController < ApplicationController\n"
           "  skip_before_action :verify_authenticity_token\n"
           "  skip_before_action :authenticate_user!, only: [:show]\n"
           "end\n")
    assert len(_csrf005(src)) == 1


def test_same_scope_skip_is_not_reported():
    src = ("class PostsController < ApplicationController\n"
           "  skip_before_action :verify_authenticity_token, only: [:hook]\n"
           "  skip_before_action :authenticate_user!, only: [:hook]\n"
           "end\n")
    assert _csrf005(src) == []


def test_commented_out_authentication_skip_does_not_count():
    src = ("class PostsController < ApplicationController\n"
           "  skip_before_action :verify_authenticity_token\n"
           "  # skip_before_action :authenticate_user!\n"
           "end\n")
    assert len(_csrf005(src)) == 1
