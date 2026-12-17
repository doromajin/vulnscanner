"""Regex repetitions that cannot backtrack catastrophically because every iteration is delimited.

`([a-zA-Z0-9-]+\\.)+` and `(\\.[^.,;]+)*` contain a quantifier inside a quantified group, which the nested-quantifier
heuristic flags.  But each iteration ends (or starts) with a literal that the inner class can never match, so the
engine has exactly one way to split the input into iterations and the time grows with the input length, not
exponentially.  `([a-z.]+\\.)+` is different: the class can match the delimiter, so the split is ambiguous.
"""
from __future__ import annotations

_NON_LITERAL = frozenset(".[](){}*+?|^$\\")
_ESC_CLASSES = {
    "w": lambda c: c.isascii() and (c.isalnum() or c == "_"),
    "d": lambda c: c.isascii() and c.isdigit(),
    "s": lambda c: c in " \t\n\r\f\v",
}
_ESC_CHARS = {"n": "\n", "t": "\t", "r": "\r", "f": "\f", "v": "\v"}


def _class_end(s: str, i: int) -> int:
    """Index just past the `]` that closes the character class starting at s[i] == '['."""
    j = i + 1
    if j < len(s) and s[j] == "^":
        j += 1
    if j < len(s) and s[j] == "]":
        j += 1
    while j < len(s):
        if s[j] == "\\":
            j += 2
            continue
        if s[j] == "]":
            return j + 1
        j += 1
    return -1


def _tokenize(s: str) -> list[tuple[str, str]] | None:
    """Split a pattern body into (atom, quantifier) pairs; None for anything this module does not model."""
    out: list[tuple[str, str]] = []
    i, n = 0, len(s)
    while i < n:
        c = s[i]
        if c == "[":
            end = _class_end(s, i)
            if end < 0:
                return None
            atom, i = s[i:end], end
        elif c == "\\":
            if i + 1 >= n:
                return None
            atom, i = s[i:i + 2], i + 2
        elif c in "()|{}":
            return None
        else:
            atom, i = c, i + 1
        quant = ""
        if i < n and s[i] in "+*?":
            quant, i = s[i], i + 1
            if i < n and s[i] in "?+":      # lazy / possessive marker
                i += 1
        out.append((atom, quant))
    return out


def _literal_of(atom: str) -> str | None:
    """The single character an atom matches, if it is a plain literal (`-`, `/`, `\\.`, `\\-`)."""
    if len(atom) == 1 and atom not in _NON_LITERAL:
        return atom
    if len(atom) == 2 and atom[0] == "\\":
        x = atom[1]
        if x in _ESC_CHARS:
            return _ESC_CHARS[x]
        if not x.isalnum():
            return x
    return None


def _class_matches(body: str, ch: str) -> bool | None:
    """Does the class body (text between the brackets, `^` removed) match *ch*?  None when unsure."""
    items: list[str] = []
    i, n = 0, len(body)
    while i < n:
        c = body[i]
        if c == "\\":
            if i + 1 >= n:
                return None
            x = body[i + 1]
            i += 2
            if x in _ESC_CLASSES:
                if _ESC_CLASSES[x](ch):
                    return True
                continue
            if x in _ESC_CHARS:
                items.append(_ESC_CHARS[x])
            elif x.isalnum():
                return None                 # \p{..}, \u.., \x.., \b inside a class: not modelled
            else:
                items.append(x)
            continue
        items.append(c)
        i += 1
    k = 0
    while k < len(items):
        if k + 2 < len(items) and items[k + 1] == "-":
            if items[k] <= ch <= items[k + 2]:
                return True
            k += 3
            continue
        if items[k] == ch:
            return True
        k += 1
    return False


def _atom_matches(atom: str, ch: str) -> bool | None:
    if atom == ".":
        return ch != "\n"
    if atom.startswith("["):
        negated = atom[1:2] == "^"
        body = atom[2:-1] if negated else atom[1:-1]
        hit = _class_matches(body, ch)
        return None if hit is None else (not hit if negated else hit)
    if len(atom) == 2 and atom[0] == "\\" and atom[1] in _ESC_CLASSES:
        return _ESC_CLASSES[atom[1]](ch)
    return None


def is_delimited_repetition(group: str) -> bool:
    """True for `(X+SEP)+` / `(SEP X+)*` where SEP is one literal character that X can never match.

    *group* is the text the nested-quantifier pattern matched: `(` body `)` and the outer quantifier.
    """
    if not group.startswith("("):
        return False
    close = group.rfind(")")
    if close < 0:
        return False
    body = group[1:close]
    if body.startswith("?:"):
        body = body[2:]
    toks = _tokenize(body)
    if toks is None or len(toks) != 2:
        return False
    (a1, q1), (a2, q2) = toks
    for rep, rq, sep, sq in ((a1, q1, a2, q2), (a2, q2, a1, q1)):
        if rq not in ("+", "*") or sq != "":
            continue
        lit = _literal_of(sep)
        if lit is None:
            continue
        if _atom_matches(rep, lit) is False:
            return True
    return False
