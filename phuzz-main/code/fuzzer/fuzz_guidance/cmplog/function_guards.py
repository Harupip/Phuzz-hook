"""Candidate values that flip a PHP function guard (contains / in_array / preg_match)."""

import re
from collections.abc import Mapping

CONTAINS_FUNCTIONS = frozenset({
    "strpos", "stripos", "strstr", "stristr",
    "str_contains", "str_starts_with", "str_ends_with",
})
_CASE_INSENSITIVE = frozenset({"stripos", "stristr"})
_MAX_CANDIDATES = 3
_MAX_VALUE_LENGTH = 256
_MAX_GROUP_DEPTH = 2


def _candidate(value, expected_result, function):
    return {"value": value, "expected_result": expected_result,
            "reason": "function_guard:" + function}


def _as_text(value):
    if isinstance(value, str):
        return value
    if isinstance(value, int) and not isinstance(value, bool):
        return str(value)
    return None


def _finish(values, runtime_value, expected_result, function):
    candidates = []
    seen = set()
    for value in values:
        if (not isinstance(value, str) or value == runtime_value or value in seen
                or len(value) > _MAX_VALUE_LENGTH):
            continue
        seen.add(value)
        candidates.append(_candidate(value, expected_result, function))
        if len(candidates) == _MAX_CANDIDATES:
            break
    return candidates


def _contains(event, function, runtime_value, result):
    needle = event.get("comparison_value")
    if not isinstance(needle, str) or not needle:
        return []
    if result is False:
        prefixed, suffixed = needle + runtime_value, runtime_value + needle
        if function == "str_starts_with":
            values = [prefixed]
        elif function == "str_ends_with":
            values = [suffixed]
        else:
            values = [prefixed]
        return _finish(values, runtime_value, True, function)
    flags = re.IGNORECASE if function in _CASE_INSENSITIVE else 0
    pattern = re.compile(re.escape(needle), flags)
    stripped = runtime_value
    while pattern.search(stripped):
        stripped = pattern.sub("", stripped)
    return _finish([stripped or "x"], runtime_value, False, function)


def _in_array(event, runtime_value, result):
    allowed = event.get("allowed_values")
    if not isinstance(allowed, list) or not allowed:
        return []
    if result is False and event.get("strict") is True:
        allowed = [item for item in allowed if isinstance(item, str)]
    texts = [_as_text(item) for item in allowed]
    if result is False:
        return _finish([text for text in texts if text is not None],
                       runtime_value, True, "in_array")
    if runtime_value + "_x" in texts:
        return []
    return _finish([runtime_value + "_x"], runtime_value, False, "in_array")


def _preg_match(event, runtime_value, result):
    if result is False or result not in (0, 1):
        return []
    pattern = event.get("comparison_value")
    if not isinstance(pattern, str):
        return []
    want_match = result == 0
    values = regex_candidates(pattern, runtime_value, want_match)
    if not values:
        return []
    return _finish(values, runtime_value, 1 if want_match else 0, "preg_match")


def function_guard_candidates(event):
    """Return up to three values expected to flip the guard recorded in ``event``."""

    if not isinstance(event, Mapping) or event.get("opcode") != "FUNCTION_GUARD":
        return []
    function = event.get("function")
    runtime_value = _as_text(event.get("runtime_value"))
    result = event.get("result")
    if not isinstance(function, str) or runtime_value is None or result is None:
        return []
    function = function.lower()
    if function in CONTAINS_FUNCTIONS:
        return _contains(event, function, runtime_value, result)
    if function == "in_array":
        return _in_array(event, runtime_value, result)
    if function == "preg_match":
        return _preg_match(event, runtime_value, result)
    return []


# --- Regex subset ---------------------------------------------------------

class _Unsupported(Exception):
    pass


_CLASS_SAMPLE = {"d": "1", "w": "a", "s": " "}
_NEGATED_POOL = "a1_-x.0 "


def _split_pattern(pattern):
    if len(pattern) < 2 or pattern[0] not in "/#~!":
        raise _Unsupported
    end = pattern.rfind(pattern[0])
    if end == 0:
        raise _Unsupported
    flags = pattern[end + 1:]
    if flags not in ("", "i"):
        raise _Unsupported
    return pattern[1:end], flags == "i"


class _Parser:
    """Parse the supported subset into (kind, payload, min_count) items."""

    def __init__(self, body):
        self.body = body
        self.pos = 0

    def peek(self):
        return self.body[self.pos] if self.pos < len(self.body) else None

    def parse(self):
        alternatives = self.alternation(0)
        if self.pos != len(self.body):
            raise _Unsupported
        return alternatives

    def alternation(self, depth):
        branches = [self.sequence(depth)]
        while self.peek() == "|":
            self.pos += 1
            branches.append(self.sequence(depth))
        return branches

    def sequence(self, depth):
        items = []
        while self.peek() not in (None, "|", ")"):
            kind, payload = self.atom(depth)
            minimum = self.quantifier() if kind not in ("bol", "eol") else None
            if minimum is None:
                minimum = 1
            items.append((kind, payload, minimum))
        return items

    def atom(self, depth):
        char = self.body[self.pos]
        self.pos += 1
        if char == "^":
            return "bol", None
        if char == "$":
            return "eol", None
        if char == ".":
            return "lit", "a"
        if char == "(":
            if depth >= _MAX_GROUP_DEPTH:
                raise _Unsupported
            if self.body.startswith("?:", self.pos):
                self.pos += 2
            elif self.peek() == "?":
                raise _Unsupported
            group = self.alternation(depth + 1)
            if self.peek() != ")":
                raise _Unsupported
            self.pos += 1
            return "group", group
        if char == "[":
            return "lit", self.char_class()
        if char == "\\":
            return "lit", self.escape()
        if char in "*+?{})]":
            raise _Unsupported
        return "lit", char

    def escape(self):
        if self.peek() is None:
            raise _Unsupported
        char = self.body[self.pos]
        self.pos += 1
        if char in _CLASS_SAMPLE:
            return _CLASS_SAMPLE[char]
        if char.isalnum():
            raise _Unsupported
        return char

    def char_class(self):
        negate = self.peek() == "^"
        if negate:
            self.pos += 1
        members = []  # concrete characters and (lo, hi) ranges
        first = True
        while True:
            char = self.peek()
            if char is None or char == "[":
                raise _Unsupported
            self.pos += 1
            if char == "]" and not first:
                break
            first = False
            if char == "\\":
                char = self.escape()
                members.append(char)
                continue
            if self.peek() == "-" and self.body[self.pos + 1:self.pos + 2] not in ("]", ""):
                self.pos += 1
                high = self.body[self.pos]
                self.pos += 1
                if high == "\\" or high == "[" or high < char:
                    raise _Unsupported
                members.append((char, high))
            else:
                members.append(char)
        if not members:
            raise _Unsupported

        def inside(candidate):
            return any(
                candidate == member if isinstance(member, str)
                else member[0] <= candidate <= member[1]
                for member in members
            )

        if negate:
            for candidate in _NEGATED_POOL:
                if not inside(candidate):
                    return candidate
            raise _Unsupported
        head = members[0]
        return head if isinstance(head, str) else head[0]

    def quantifier(self):
        char = self.peek()
        if char in ("*", "?"):
            minimum = 0
            self.pos += 1
        elif char == "+":
            minimum = 1
            self.pos += 1
        elif char == "{":
            match = re.compile(r"\{(\d+)(?:,(\d*))?\}").match(self.body, self.pos)
            if not match:
                raise _Unsupported
            minimum = int(match.group(1))
            if minimum > _MAX_VALUE_LENGTH:
                raise _Unsupported
            if match.group(2):
                if int(match.group(2)) < minimum:
                    raise _Unsupported
            self.pos = match.end()
        else:
            return None
        if self.peek() in ("?", "+"):  # lazy / possessive
            raise _Unsupported
        return minimum


def _generate(branches):
    """First-branch minimal string, or None once it would exceed the value limit."""

    parts = []
    total = 0
    for kind, payload, minimum in branches[0]:
        if kind == "lit":
            piece = payload
        elif kind == "group":
            piece = _generate(payload)
            if piece is None:
                return None
        else:
            continue
        total += len(piece) * minimum
        if total > _MAX_VALUE_LENGTH:
            return None
        parts.append(piece * minimum)
    return "".join(parts)


def regex_candidates(pattern, runtime_value, want_match):
    """Strings that match (or do not match) a PHP pattern; ``None`` if unsupported."""

    try:
        body, ignore_case = _split_pattern(pattern)
        branches = _Parser(body).parse()
        compiled = re.compile(body, re.IGNORECASE if ignore_case else 0)
    except (_Unsupported, re.error):
        return None
    if want_match:
        generated = _generate(branches)
        if generated is None:
            return None
        trial = [generated]
    else:
        trial = ["", "x", runtime_value[:-1]]
    found = []
    for value in trial:
        if value not in found and bool(compiled.search(value)) == want_match:
            found.append(value)
    return found
