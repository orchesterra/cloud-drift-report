"""`.driftignore` rules: leave known, accepted findings out of the report.

The syntax is driftctl's, so an existing driftctl file keeps working, plus tag rules:

    # a comment; text after " #" on a line is a comment too
    aws_s3_bucket.cloudtrail-logs-*        whole resource: <type>.<id>, * and ? are wildcards
    aws_iam_role.*                         every resource of a type (a bare type works too)
    aws_instance.i-0abc123.tags.Patched    one attribute: <type>.<id>.<attribute path>
    aws_s3_bucket.logs\\.example\\.com     escape a dot that is part of the id with a backslash
    tag:ManagedBy=karpenter                any resource with this tag (tag:Key alone matches any value)
    !aws_iam_role.prod-admin               exception: report this one even if an earlier line ignores it
    aws_security_group.legacy  # incident 4411 cleanup, expires: 2027-03-01

A rule's trailing comment is its reason. `expires: YYYY-MM-DD` in it ends the rule: from that date (UTC) on the
rule no longer matches, so what it hid is reported again, labelled with the rule. A date that isn't YYYY-MM-DD
gets a warning and the rule keeps working with no expiry.

Later lines win, as in .gitignore. The <id> is compared with the Terraform address (with and without
module path and index), the resource name, the physical id or ARN and the last part of the ARN, so
both driftctl-style ids and Terraform names work.

Standard library only. OrchesTerra runs the same cases (tests/fixtures/driftignore_cases.json), so
keep the two in step when the syntax changes.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, replace
from datetime import date, datetime, timezone
from fnmatch import fnmatchcase
from typing import Any, Iterable

FILENAME = ".driftignore"


@dataclass(frozen=True)
class Rule:
    line: str          # as written, for "ignored by" messages
    negate: bool
    type: str = ""     # type glob; empty for tag rules
    rest: str = ""     # id glob, possibly followed by an attribute path (escapes kept)
    tag_key: str = ""
    tag_value: str | None = None  # None = any value
    expires: date | None = None   # last day the rule works is the day before
    reason: str = ""              # the trailing comment, without the expiry
    file: str = ""
    lineno: int = 0

    def expired(self, on: date) -> bool:
        return self.expires is not None and on >= self.expires

    def days_left(self, on: date) -> int | None:
        return None if self.expires is None else (self.expires - on).days

    def where(self) -> str:
        return f"{self.file or FILENAME}:{self.lineno}" if self.lineno else (self.file or FILENAME)

    def as_dict(self, on: date | None = None) -> dict:
        d = {"file": self.file or FILENAME, "line": self.lineno, "rule": self.line,
             "expires": self.expires.isoformat() if self.expires else None, "reason": self.reason or None}
        if on is not None and self.expires is not None:
            d["days_left"] = self.days_left(on)
        return d


def today() -> date:
    """The scan date in UTC (tests replace this)."""
    return datetime.now(timezone.utc).date()


_EXPIRES = re.compile(r"(?:^|(?<=[\s,;(]))expires:\s*(\S*)", re.IGNORECASE)


def _split_comment(raw: str) -> tuple[str, str]:
    """(rule text, trailing comment) for one line; both empty for a comment line."""
    line = raw.strip()
    if line.startswith("#"):
        return "", ""
    parts = re.split(r"\s+#", line, maxsplit=1)
    return parts[0].strip(), (parts[1].strip() if len(parts) > 1 else "")


def _strip_comment(raw: str) -> str:
    return _split_comment(raw)[0]


def _comment(comment: str) -> tuple[str, date | None, str | None]:
    """(reason, expiry date, the expiry text when it is not a date) from a rule's trailing comment."""
    m = _EXPIRES.search(comment)
    if not m:
        return comment.strip(), None, None
    value = m.group(1).rstrip(",;.)")
    reason = (comment[:m.start()] + " " + comment[m.end():]).strip().strip(",;").strip()
    reason = re.sub(r"\s*[,;]\s*[,;]\s*", ", ", re.sub(r"\s{2,}", " ", reason))
    try:
        if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", value):
            raise ValueError
        return reason, date.fromisoformat(value), None
    except ValueError:
        return reason, None, value or "(empty)"


def _rule(line: str) -> Rule | None:
    """The rule on one comment-free line, or None when the line is not a valid rule."""
    negate = line.startswith("!")
    body = line[1:].strip() if negate else line
    if not body or re.search(r"\s", body):
        return None
    if body.startswith("tag:"):
        key, sep, value = body[4:].partition("=")
        return Rule(line, negate, tag_key=key, tag_value=value if sep else None) if key else None
    rtype, dot, rest = body.partition(".")
    if not rtype or (dot and not rest) or re.search(r"(?<!\\)\.$", body):
        return None
    return Rule(line, negate, type=rtype, rest=rest or "*")


def parse(text: str, file: str = "") -> list[Rule]:
    """Valid rules in order, with their reason, expiry, file and line number; invalid lines are skipped
    (see problems()), and an expiry that isn't a date is left off (see expiry_problems())."""
    out = []
    for n, raw in enumerate(text.splitlines(), 1):
        line, comment = _split_comment(raw)
        rule = _rule(line) if line else None
        if rule:
            reason, expires, _bad = _comment(comment)
            out.append(replace(rule, expires=expires, reason=reason, file=file, lineno=n))
    return out


def expiry_problems(text: str) -> list[tuple[int, str]]:
    """(line number, expiry text) for every rule whose `expires:` is not a YYYY-MM-DD date."""
    out = []
    for n, raw in enumerate(text.splitlines(), 1):
        line, comment = _split_comment(raw)
        if line and _rule(line):
            bad = _comment(comment)[2]
            if bad:
                out.append((n, bad))
    return out


def expiring(rules: list[Rule], on: date, days: int) -> list[tuple[Rule, int]]:
    """(rule, days left) for rules that expire within `days` days of `on` (0 turns this off)."""
    if days <= 0:
        return []
    return [(r, r.days_left(on)) for r in rules
            if r.expires is not None and not r.expired(on) and r.days_left(on) <= days]


def expired(rules: list[Rule], on: date) -> list[Rule]:
    return [r for r in rules if r.expired(on)]


def problems(text: str) -> list[tuple[int, str]]:
    """(line number, text) for every line that is not a comment, blank or a valid rule."""
    out = []
    for n, raw in enumerate(text.splitlines(), 1):
        line = _strip_comment(raw)
        if line and _rule(line) is None:
            out.append((n, line))
    return out


def escape_id(value: str) -> str:
    """Write an id so a rule matches exactly it: dots escaped, wildcard characters bracketed."""
    return re.sub(r"([*?\[])", r"[\1]", value).replace(".", "\\.")


def load(paths: Iterable[str], warn=None, name=None) -> tuple[list[Rule], list[str]]:
    """Rules from every file that exists, in order, and the files that were read.

    warn(message) is called for each line that is not a valid rule and each expiry that is not a date.
    name(path) is how a file is named in rules and messages (default: the path as given).
    """
    rules: list[Rule] = []
    used = []
    for path in paths:
        if path and os.path.isfile(path):
            with open(path, encoding="utf-8") as fh:
                text = fh.read()
            shown = name(path) if name else path
            rules.extend(parse(text, shown))
            if warn:
                for n, line in problems(text):
                    warn(f"{shown}:{n}: not a valid rule, skipped: {line}")
                for n, value in expiry_problems(text):
                    warn(f"{shown}:{n}: expiry {value!r} is not a YYYY-MM-DD date; the rule stays on with no expiry")
            used.append(path)
    return rules, used


def _split_unescaped(text: str) -> list[str]:
    return [p.replace("\\.", ".") for p in re.split(r"(?<!\\)\.", text)]


def _norm_path(path: str) -> str:
    """ingress[0].cidr_blocks and /SecurityGroupIngress/0 both become dotted paths."""
    p = re.sub(r"\[(\d+)\]", r".\1", path.strip().lstrip("/").replace("/", "."))
    return p.strip(".")


def candidate_ids(f: Any) -> set[str]:
    """Names a rule's <id> may refer to for this finding."""
    out = set()
    address = getattr(f, "address", "") or ""
    physical = getattr(f, "physical_id", "") or ""
    rtype = getattr(f, "type", "") or ""
    for value in (address, physical):
        if value:
            out.add(value)
    if address and rtype and f"{rtype}." in address:
        name = address.rsplit(f"{rtype}.", 1)[1]  # drops module.x. prefix
        out.add(name)
        out.add(re.sub(r"\[[^\]]*\]$", "", name))  # drops [0] / ["key"]
    short = short_id(physical)
    if short != physical:
        out.add(short)
    return {c for c in out if c}


def short_id(physical: str) -> str:
    """The resource part of an ARN: role/app -> app, security-group/sg-1 -> sg-1, log-group:/aws/x:* -> /aws/x.

    Anything that is not an ARN comes back unchanged.
    """
    if not physical.startswith("arn:") or physical.count(":") < 5:
        return physical
    tail = physical.split(":", 5)[5]
    if "/" not in tail and ":" not in tail:  # s3:::bucket, sqs:...:queue
        return tail if tail.strip("*") else physical
    if tail.endswith(":*"):
        tail = tail[:-2]
    for sep in ("/", ":"):
        kind, found, rest = tail.partition(sep)
        if found and rest.strip("*") and re.fullmatch(r"[A-Za-z][A-Za-z0-9-]*", kind):
            return rest
    return physical


def _type_ok(rule: Rule, f: Any) -> bool:
    return fnmatchcase(getattr(f, "type", "") or "", rule.type)


def _id_ok(pattern: str, ids: set[str]) -> bool:
    return any(fnmatchcase(i, pattern) for i in ids)


def _resource_match(rule: Rule, f: Any, ids: set[str]) -> bool:
    if rule.tag_key:
        tags = getattr(f, "tags", None) or {}
        return any(fnmatchcase(k, rule.tag_key) and (rule.tag_value is None or fnmatchcase(str(v), rule.tag_value))
                   for k, v in tags.items())
    return _type_ok(rule, f) and _id_ok(rule.rest.replace("\\.", "."), ids)


def _attribute_rule(rule: Rule, f: Any, ids: set[str]) -> str | None:
    """The attribute path this rule ignores on this finding, or None."""
    if rule.tag_key or not _type_ok(rule, f):
        return None
    parts = _split_unescaped(rule.rest)
    for i in range(1, len(parts)):
        if _id_ok(".".join(parts[:i]), ids):
            return _norm_path(".".join(parts[i:]))
    return None


def _path_ok(pattern: str, path: str) -> bool:
    p = _norm_path(path)
    return fnmatchcase(p, pattern) or p.startswith(pattern + ".")


@dataclass
class Outcome:
    ignored: bool = False
    rule: str = ""                 # line that ignored the whole finding
    dropped_paths: tuple[str, ...] = ()  # attribute changes removed by attribute rules
    expired: tuple[Rule, ...] = ()  # expired rules that would still hide this finding (or some of its changes)


def _decide(rules: list[Rule], f: Any, ids: set[str]) -> tuple[Rule | None, bool, dict[str, Rule]]:
    """(rule that ignores the whole resource, whether every change is dropped, path -> rule that drops it)."""
    whole = None
    for rule in rules:
        if _resource_match(rule, f, ids):
            whole = rule
    if whole is not None and not whole.negate:
        return whole, False, {}
    changes = getattr(f, "changes", None) or []
    dropped: dict[str, Rule] = {}
    for ch in changes:
        by = None
        for rule in rules:
            pattern = _attribute_rule(rule, f, ids)
            if pattern and _path_ok(pattern, ch.path):
                by = rule
        if by is not None and not by.negate:
            dropped[ch.path] = by
    return None, bool(changes) and len(dropped) == len(changes), dropped


def evaluate(rules: list[Rule], f: Any, on: date | None = None) -> Outcome:
    """What the rules do to one finding on date `on` (default: today in UTC). Expired rules don't match."""
    if not rules:
        return Outcome()
    on = on or today()
    ids = candidate_ids(f)
    live = [r for r in rules if not r.expired(on)]
    whole, all_dropped, dropped = _decide(live, f, ids)
    if whole is not None:
        return Outcome(True, whole.line)
    if all_dropped:
        return Outcome(True, "attribute rules", tuple(dropped))
    back: list[Rule] = []
    if len(live) != len(rules):  # what the expired rules would have hidden
        was_whole, _was_all, was_dropped = _decide(rules, f, ids)
        if was_whole is not None:
            back.append(was_whole)
        else:
            back.extend(r for p, r in was_dropped.items() if p not in dropped)
    return Outcome(False, "", tuple(dropped), tuple(dict.fromkeys(r for r in back if r.expired(on))))
