import json
import sys
from datetime import date
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "skills" / "cloud-drift-report" / "scripts"))

import drift_ignore as ig  # noqa: E402
import drift_report as dr  # noqa: E402

CASES = json.loads((ROOT / "tests" / "fixtures" / "driftignore_cases.json").read_text())["cases"]
PLAN = ROOT / "tests" / "fixtures" / "refresh_plan.json"


def make_finding(spec):
    return dr.Finding(
        source="test", location="", address=spec["address"], type=spec["type"], action=spec["action"],
        changes=[dr.Change(p, None, "x") for p in spec.get("paths", [])],
        physical_id=spec.get("physical_id", ""), tags=spec.get("tags", {}))


@pytest.mark.parametrize("case", CASES, ids=[c["name"] for c in CASES])
def test_shared_cases(case):
    rules = ig.parse("\n".join(case["rules"]))
    f = make_finding(case["finding"])
    on = date.fromisoformat(case["today"]) if "today" in case else None
    report = dr.apply_ignore(dr.Report([f], "test", "t"), rules, on=on)
    assert [d["rule"] for d in f.expired_rules] == case.get("expired_rules", [])
    if case["expect"] == "ignored":
        assert not report.findings and len(report.ignored) == 1
    elif case["expect"] == "kept":
        assert report.findings == [f] and [c.path for c in f.changes] == case["finding"].get("paths", [])
    else:
        assert [c.path for c in report.findings[0].changes] == case["kept_paths"]


def test_attribute_rule_recomputes_severity():
    found = {f.address: f for f in dr.load_plan_file(str(PLAN))}
    sg = found["aws_security_group.web"]
    sg.changes.append(dr.Change("tags.Owner", None, "ops"))
    report = dr.apply_ignore(dr.Report([sg], "terraform", "t"), ig.parse("aws_security_group.web.ingress"))
    assert [c.path for c in report.findings[0].changes] == ["tags.Owner"]
    assert report.findings[0].explanation.startswith("Tag")


def test_bad_lines_are_reported():
    assert ig.problems("aws_s3_bucket.ok\naws s3 bucket\ntag:\n!\naws_iam_role.*.\n") == [
        (2, "aws s3 bucket"), (3, "tag:"), (4, "!"), (5, "aws_iam_role.*.")]


def test_cli_reads_driftignore_and_reports_it(tmp_path, monkeypatch, capsys):
    (tmp_path / ".driftignore").write_text("aws_s3_bucket.logs\naws_iam_role_policy.*\n")
    monkeypatch.chdir(tmp_path)
    out = tmp_path / "r.json"
    assert dr.main(["terraform", "--plan-json", str(PLAN), "-f", "json", "-o", str(out), "--fail-on-drift"]) == 2
    doc = json.loads(out.read_text())
    assert doc["schema"] == 1 and doc["summary"]["ignored"] == 2 and doc["summary"]["total"] == 4
    assert {i["rule"] for i in doc["ignored"]} == {"aws_s3_bucket.logs", "aws_iam_role_policy.*"}
    assert all("tags" not in f for f in doc["findings"])
    assert "2 findings ignored by .driftignore " in capsys.readouterr().err  # relative path, no home dir

    md = dr.main(["terraform", "--plan-json", str(PLAN), "--no-ignore", "-f", "json", "-o", str(tmp_path / "all.json")])
    assert md == 0 and json.loads((tmp_path / "all.json").read_text())["summary"]["total"] == 6


def test_everything_ignored_passes_ci(tmp_path, monkeypatch):
    (tmp_path / "rules").write_text("*\n")
    monkeypatch.chdir(tmp_path)
    assert dr.main(["terraform", "--plan-json", str(PLAN), "--ignore", "rules", "--fail-on-drift",
                    "-o", str(tmp_path / "r.md")]) == 0
    assert "6 findings ignored by rules" in (tmp_path / "r.md").read_text()


def test_missing_ignore_file_is_an_error(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    assert dr.main(["terraform", "--plan-json", str(PLAN), "--ignore", "nope"]) == 1
    assert "nope not found" in capsys.readouterr().err


def test_generated_driftignore_ignores_everything_it_lists(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    gen = tmp_path / "baseline"
    assert dr.main(["terraform", "--plan-json", str(PLAN), "-f", "driftignore", "-o", str(gen)]) == 0
    text = gen.read_text()
    assert text.startswith("# ") and "aws_security_group.web" in text
    report = dr.apply_ignore(dr.Report(dr.load_plan_file(str(PLAN)), "terraform", "t"), ig.parse(text))
    assert not report.findings and len(report.ignored) == 6


def test_escaped_id_matches_only_itself():
    odd = dr.Finding("aws", "us-east-1", "logs.example.com*[1]?", "aws_s3_bucket", dr.UNMANAGED,
                     physical_id="logs.example.com*[1]?")
    other = dr.Finding("aws", "us-east-1", "logsXexample.com-other", "aws_s3_bucket", dr.UNMANAGED,
                       physical_id="logsXexample.com-other")
    rules = ig.parse("aws_s3_bucket." + ig.escape_id(odd.physical_id))
    report = dr.apply_ignore(dr.Report([odd, other], "aws", "t"), rules)
    assert report.findings == [other] and report.ignored[0][0] is odd


def test_coverage_counts_follow_ignores():
    f = dr.Finding("aws", "us-east-1", "scratch", "aws_s3_bucket", dr.UNMANAGED, physical_id="arn:aws:s3:::scratch")
    report = dr.Report([f], "aws", "t", coverage={"listed": 5, "in_iac": 4, "not_in_iac": 1})
    dr.apply_ignore(report, ig.parse("aws_s3_bucket.scratch"), ["rules"])
    assert report.coverage["not_in_iac"] == 0 and report.coverage["ignored"] == 1
    assert "1 finding ignored by rules" in dr.render_markdown(report)


@pytest.mark.parametrize("arn,short", [
    ("arn:aws:iam::111111111111:role/app", "app"),
    ("arn:aws:iam::111111111111:role/service-role/app", "service-role/app"),
    ("arn:aws:ec2:us-east-1:111111111111:security-group/sg-0abc", "sg-0abc"),
    ("arn:aws:logs:us-east-1:111111111111:log-group:/aws/lambda/resize:*", "/aws/lambda/resize"),
    ("arn:aws:lambda:us-east-1:111111111111:function:legacy-report", "legacy-report"),
    ("arn:aws:sqs:us-east-1:111111111111:jobs", "jobs"),
    ("arn:aws:s3:::acme-logs", "acme-logs"),
    ("arn:aws:logs:us-east-1:111111111111:log-group:*", "arn:aws:logs:us-east-1:111111111111:log-group:*"),
    ("i-0abc", "i-0abc"),
])
def test_short_id(arn, short):
    assert ig.short_id(arn) == short


def test_generated_rule_for_a_log_group_hides_only_that_log_group():
    mine = dr.Finding("aws", "us-east-1", "/aws/lambda/resize", "aws_cloudwatch_log_group", dr.UNMANAGED,
                      physical_id="arn:aws:logs:us-east-1:111111111111:log-group:/aws/lambda/resize:*")
    other = dr.Finding("aws", "us-east-1", "/aws/lambda/other", "aws_cloudwatch_log_group", dr.UNMANAGED,
                       physical_id="arn:aws:logs:us-east-1:111111111111:log-group:/aws/lambda/other:*")
    rules = ig.parse(dr.render_driftignore(dr.Report([mine], "aws", "t")))
    report = dr.apply_ignore(dr.Report([mine, other], "aws", "t"), rules)
    assert report.findings == [other]


def test_regenerating_keeps_existing_rules(tmp_path, monkeypatch):
    (tmp_path / ".driftignore").write_text("# ours\ntag:temporary\naws_iam_role_policy.*\n")
    monkeypatch.chdir(tmp_path)
    assert dr.main(["terraform", "--plan-json", str(PLAN), "-o", ".driftignore"]) == 0  # no -f: name decides
    text = (tmp_path / ".driftignore").read_text()
    assert "tag:temporary" in text and text.count("aws_iam_role_policy") == 1
    rules = ig.parse(text)
    report = dr.apply_ignore(dr.Report(dr.load_plan_file(str(PLAN)), "terraform", "t"), rules)
    assert not report.findings


EXPIRY_RULES = """\
aws_s3_bucket.logs  # incident 4411 cleanup, expires: 2027-03-01
aws_iam_role_policy.*  # expires: 2027-03-10
aws_lambda_function.gone  # expires: 2027-01-01
aws_security_group.web  # expires: soon
"""


def test_expiry_problems_and_reason():
    rules = ig.parse(EXPIRY_RULES, ".driftignore")
    assert [(r.lineno, r.expires, r.reason) for r in rules] == [
        (1, date(2027, 3, 1), "incident 4411 cleanup"), (2, date(2027, 3, 10), ""),
        (3, date(2027, 1, 1), ""), (4, None, "")]
    assert ig.expiry_problems(EXPIRY_RULES) == [(4, "soon")]
    assert ig.parse("aws_s3_bucket.a  # owner: data; Expires: 2027-03-01.")[0].reason == "owner: data"
    assert [(r.line, d) for r, d in ig.expiring(rules, date(2027, 2, 24), 14)] == [
        ("aws_s3_bucket.logs", 5), ("aws_iam_role_policy.*", 14)]
    assert ig.expiring(rules, date(2027, 2, 24), 0) == []
    assert [r.line for r in ig.expired(rules, date(2027, 3, 1))] == ["aws_s3_bucket.logs", "aws_lambda_function.gone"]


def test_cli_expired_and_expiring_rules(tmp_path, monkeypatch, capsys):
    (tmp_path / ".driftignore").write_text(EXPIRY_RULES)
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(ig, "today", lambda: date(2027, 3, 1))
    out = [str(tmp_path / f"r.{x}") for x in ("json", "md", "html", "csv", "sarif")]
    args = ["terraform", "--plan-json", str(PLAN), "--fail-on-drift"] + [a for o in out for a in ("-o", o)]
    assert dr.main(args) == 2
    err = capsys.readouterr().err
    assert ".driftignore:4: expiry 'soon' is not a YYYY-MM-DD date; the rule stays on with no expiry" in err
    assert ("warning: .driftignore:1: rule aws_s3_bucket.logs expired on 2027-03-01 (incident 4411 cleanup); "
            "1 finding it hid is reported again.") in err
    assert "warning: .driftignore:3: rule aws_lambda_function.gone expired on 2027-01-01; it hides nothing now" in err
    assert "warning: .driftignore:2: rule aws_iam_role_policy.* expires on 2027-03-10, in 9 days." in err

    doc = json.loads((tmp_path / "r.json").read_text())
    back = [f for f in doc["findings"] if f.get("expired_rules")]
    assert [f["address"] for f in back] == ["aws_s3_bucket.logs"]
    assert back[0]["expired_rules"] == [{"file": ".driftignore", "line": 1, "rule": "aws_s3_bucket.logs",
                                         "expires": "2027-03-01", "reason": "incident 4411 cleanup"}]
    assert doc["expiring_rules"] == [{"file": ".driftignore", "line": 2, "rule": "aws_iam_role_policy.*",
                                      "expires": "2027-03-10", "reason": None, "days_left": 9}]
    assert [(r["rule"], r["findings_back"]) for r in doc["expired_rules"]] == [
        ("aws_s3_bucket.logs", 1), ("aws_lambda_function.gone", 0)]
    label = "Reported again: rule aws_s3_bucket.logs (.driftignore:1) expired on 2027-03-01 (incident 4411 cleanup)."
    md = (tmp_path / "r.md").read_text()
    assert label in md and "### .driftignore rules expiring soon" in md and "### Expired .driftignore rules" in md
    assert "| `aws_iam_role_policy.*` | .driftignore:2 | 2027-03-10 | 9 |  |" in md
    page = (tmp_path / "r.html").read_text()
    assert "<span class=back>" + label + "</span>" in page and "rules expiring soon</h2>" in page
    assert label in (tmp_path / "r.csv").read_text() and label in (tmp_path / "r.sarif").read_text()


def test_expiry_warning_off_and_never_changes_exit_code(tmp_path, monkeypatch, capsys):
    (tmp_path / ".driftignore").write_text("*  # expires: 2027-03-10\n")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(ig, "today", lambda: date(2027, 3, 1))
    assert dr.main(["terraform", "--plan-json", str(PLAN), "--fail-on-drift", "-o", "r.md"]) == 0
    assert "expires on 2027-03-10, in 9 days" in capsys.readouterr().err
    assert "expiring soon" in (tmp_path / "r.md").read_text()
    assert dr.main(["terraform", "--plan-json", str(PLAN), "--fail-on-drift", "--expiry-warning-days", "0",
                    "-o", "r.md"]) == 0
    assert "expires on" not in capsys.readouterr().err and "expiring" not in (tmp_path / "r.md").read_text()
    monkeypatch.setattr(ig, "today", lambda: date(2027, 3, 10))
    assert dr.main(["terraform", "--plan-json", str(PLAN), "--fail-on-drift", "-o", "r.md"]) == 2
