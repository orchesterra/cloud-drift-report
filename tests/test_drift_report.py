import csv
import io
import json
import os
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "skills" / "cloud-drift-report" / "scripts"))

import drift_report as dr  # noqa: E402

FIXTURE = ROOT / "tests" / "fixtures" / "refresh_plan.json"


def by_addr(findings):
    return {f.address: f for f in findings}


# --- Terraform plan parsing ------------------------------------------------

def test_plan_json_findings_and_severity():
    found = by_addr(dr.load_plan_file(str(FIXTURE)))
    assert set(found) == {"aws_security_group.web", "aws_s3_bucket.logs", "aws_instance.worker",
                          "aws_sqs_queue.jobs", "aws_db_instance.main", "aws_iam_role_policy.app"}

    sg = found["aws_security_group.web"]
    assert sg.severity == "high"
    assert sg.action == dr.CHANGED
    assert "0.0.0.0/0" in sg.explanation
    assert [c.path for c in sg.changes] == ["ingress[1]"]  # one added rule, reported whole
    assert sg.changes[0].before is None and sg.changes[0].after["cidr_blocks"] == ["0.0.0.0/0"]
    assert sg.physical_id.startswith("arn:aws:ec2")

    tags = found["aws_s3_bucket.logs"]
    assert tags.severity == "low"
    assert [c.path for c in tags.changes] == ["tags.CostCenter"]  # tags_all duplicate dropped
    assert "Tag added" in tags.explanation

    assert found["aws_instance.worker"].severity == "medium"
    assert "instance_type" in found["aws_instance.worker"].explanation

    q = found["aws_sqs_queue.jobs"]
    assert q.action == dr.DELETED and q.severity == "medium" and q.changes == []
    assert "Deleted outside IaC" in q.explanation

    assert found["aws_iam_role_policy.app"].severity == "high"
    assert "Policy" in found["aws_iam_role_policy.app"].explanation


def test_sensitive_values_are_masked():
    db = by_addr(dr.load_plan_file(str(FIXTURE)))["aws_db_instance.main"]
    assert db.severity == "high"  # password changes are security relevant
    assert "Password or secret" in db.explanation
    (change,) = db.changes
    assert change.before == "(sensitive)"
    out = dr.render_json(dr.Report([db], "terraform", "x"))
    assert "old-secret" not in out and "new-secret" not in out


def test_diff_treats_empty_as_missing_and_reports_list_items_whole():
    changes = dr.diff_attributes(
        {"ingress": [], "tags": None, "x": {"a": 1}},
        {"ingress": [{"from_port": 22, "cidr_blocks": ["0.0.0.0/0"]}], "tags": {}, "x": {"a": 2}})
    assert [(c.path, c.before) for c in changes] == [("ingress[0]", None), ("x.a", 1)]
    removed = dr.diff_attributes({"rules": [{"p": 1}, {"p": 2}]}, {"rules": [{"p": 1}]})
    assert [(c.path, c.before, c.after) for c in removed] == [("rules[1]", {"p": 2}, None)]


def test_tags_all_mirror_dropped_but_default_tags_change_kept():
    mirrored = dr.diff_attributes(
        {"tags": {"Env": "prod"}, "tags_all": {"Env": "prod", "Owner": "ops"}},
        {"tags": {"Env": "dev"}, "tags_all": {"Env": "dev", "Owner": "ops"}})
    assert [(c.path, c.before, c.after) for c in mirrored] == [("tags.Env", "prod", "dev")]
    both = dr.diff_attributes(
        {"tags": {"Env": "prod"}, "tags_all": {"Env": "prod", "Owner": "ops"}},
        {"tags": {"Env": "dev"}, "tags_all": {"Env": "dev", "Owner": "someone"}})
    assert [(c.path, c.before, c.after) for c in both] == [
        ("tags.Env", "prod", "dev"), ("tags_all.Owner", "ops", "someone")]


def test_empty_drift_and_noop():
    assert dr.parse_plan_json({"format_version": "1.2"}) == []
    assert dr.parse_plan_json({"resource_drift": [{"address": "a", "change": {"actions": ["no-op"]}}]}) == []


def test_streaming_json_log(tmp_path):
    log = tmp_path / "plan.log"
    log.write_text("\n".join(json.dumps(m) for m in [
        {"type": "version", "terraform": "1.11.0"},
        {"type": "resource_drift", "change": {"resource": {"addr": "aws_s3_bucket.a", "resource_type": "aws_s3_bucket"}, "action": "update"}},
        {"type": "resource_drift", "change": {"resource": {"addr": "aws_iam_role.r", "resource_type": "aws_iam_role"}, "action": "delete"}},
    ]))
    found = by_addr(dr.load_plan_file(str(log)))
    assert found["aws_s3_bucket.a"].action == dr.CHANGED
    assert found["aws_iam_role.r"].action == dr.DELETED and found["aws_iam_role.r"].severity == "high"


def test_rejects_non_plan_json(tmp_path):
    p = tmp_path / "x.json"
    p.write_text('{"hello": 1}')
    with pytest.raises(ValueError):
        dr.load_plan_file(str(p))


def test_run_terraform_is_refresh_only_and_lock_free(tmp_path, monkeypatch):
    (tmp_path / ".terraform").mkdir()
    calls = []
    plan = json.loads(FIXTURE.read_text())

    def runner(cmd, **kw):
        calls.append(cmd)
        out = json.dumps(plan) if "show" in cmd else ""
        return SimpleNamespace(returncode=0, stdout=out, stderr="")

    monkeypatch.setattr(dr.shutil, "which", lambda name: "/usr/bin/" + name)
    findings = dr.run_terraform(str(tmp_path), "tofu", runner=runner)
    assert len(findings) == 6
    plan_cmd, show_cmd = calls
    assert plan_cmd[0] == "tofu" and "plan" in plan_cmd and "-refresh-only" in plan_cmd and "-lock=false" in plan_cmd
    assert not any(a in ("apply", "import", "state", "refresh") for a in plan_cmd + show_cmd)
    assert show_cmd[2:4] == ["show", "-json"]


def test_run_terraform_passes_profile_to_the_provider(tmp_path, monkeypatch):
    (tmp_path / ".terraform").mkdir()
    envs = []
    plan = json.loads(FIXTURE.read_text())

    def runner(cmd, **kw):
        envs.append(kw.get("env"))
        return SimpleNamespace(returncode=0, stdout=json.dumps(plan) if "show" in cmd else "", stderr="")

    monkeypatch.setattr(dr.shutil, "which", lambda name: "/usr/bin/" + name)
    dr.run_terraform(str(tmp_path), "terraform", runner=runner, profile="prod-sso")
    assert [e["AWS_PROFILE"] for e in envs] == ["prod-sso", "prod-sso"]
    dr.run_terraform(str(tmp_path), "terraform", runner=runner)
    assert envs[2:] == [None, None]  # no flag: the environment is left alone


def test_run_terraform_needs_init(tmp_path, monkeypatch):
    monkeypatch.setattr(dr.shutil, "which", lambda name: "/usr/bin/" + name)
    with pytest.raises(RuntimeError, match="init"):
        dr.run_terraform(str(tmp_path), "tofu", runner=lambda *a, **k: None)


# --- CloudFormation --------------------------------------------------------

class FakePaginator:
    def __init__(self, pages):
        self.pages = pages

    def paginate(self, **kw):
        return iter(self.pages)


class FakeCfn:
    """Records calls; only read/drift-check APIs exist, so any write would raise AttributeError."""

    def __init__(self, drifts_by_stack, polls=1, fail=None):
        self.drifts = drifts_by_stack
        self.polls = polls
        self.fail = fail or set()
        self.calls = []

    def get_paginator(self, name):
        assert name == "list_stacks"
        return FakePaginator([{"StackSummaries": [
            {"StackName": n} for n in self.drifts] + [{"StackName": "nested", "ParentId": "arn:parent"}]}])

    def detect_stack_drift(self, StackName):
        self.calls.append(("detect", StackName))
        if StackName in self.fail:
            raise RuntimeError("AccessDenied")
        return {"StackDriftDetectionId": f"det-{StackName}"}

    def describe_stack_drift_detection_status(self, StackDriftDetectionId):
        self.calls.append(("status", StackDriftDetectionId))
        if sum(1 for c in self.calls if c[0] == "status") <= self.polls:
            return {"DetectionStatus": "DETECTION_IN_PROGRESS"}
        name = StackDriftDetectionId[4:]
        return {"DetectionStatus": "DETECTION_COMPLETE",
                "StackDriftStatus": "DRIFTED" if self.drifts[name] else "IN_SYNC"}

    def describe_stack_resource_drifts(self, StackName, StackResourceDriftStatusFilters, NextToken=None):
        self.calls.append(("drifts", StackName, NextToken))
        items = self.drifts[StackName]
        if NextToken is None and len(items) > 1:
            return {"StackResourceDrifts": items[:1], "NextToken": "page2"}
        return {"StackResourceDrifts": items[1:] if NextToken else items}


SG_DRIFT = {
    "LogicalResourceId": "WebSG", "PhysicalResourceId": "sg-0f1e2d3c4b5a69788", "ResourceType": "AWS::EC2::SecurityGroup",
    "StackResourceDriftStatus": "MODIFIED",
    "PropertyDifferences": [{"PropertyPath": "/SecurityGroupIngress/1", "ExpectedValue": "null",
                             "ActualValue": '{"CidrIp":"0.0.0.0/0","FromPort":22,"IpProtocol":"tcp","ToPort":22}',
                             "DifferenceType": "ADD"}]}
TAG_DRIFT = {
    "LogicalResourceId": "ReceiptsBucket", "PhysicalResourceId": "acme-payments-receipts", "ResourceType": "AWS::S3::Bucket",
    "StackResourceDriftStatus": "MODIFIED",
    "PropertyDifferences": [{"PropertyPath": "/Tags/1/Value", "ExpectedValue": "dev", "ActualValue": "prod",
                             "DifferenceType": "NOT_EQUAL"}]}
DELETED_DRIFT = {
    "LogicalResourceId": "JobsQueue", "PhysicalResourceId": "https://sqs.us-east-1.amazonaws.com/111122223333/batch-jobs", "ResourceType": "AWS::SQS::Queue",
    "StackResourceDriftStatus": "DELETED", "PropertyDifferences": []}
LAMBDA_DRIFT = {
    "LogicalResourceId": "WebhookFunction", "PhysicalResourceId": "payments-api-webhook", "ResourceType": "AWS::Lambda::Function",
    "StackResourceDriftStatus": "MODIFIED",
    "PropertyDifferences": [{"PropertyPath": "/MemorySize", "ExpectedValue": "128", "ActualValue": "1024",
                             "DifferenceType": "NOT_EQUAL"}]}


def test_cloudformation_all_stacks_with_wait_and_paging():
    cfn = FakeCfn({"app": [SG_DRIFT, TAG_DRIFT], "data": [DELETED_DRIFT, LAMBDA_DRIFT], "clean": []}, polls=2)
    sleeps = []
    findings, statuses = dr.run_cloudformation(cfn, None, "us-east-1", sleep=sleeps.append, log=lambda *a, **k: None)
    assert statuses == {"app": "DRIFTED", "data": "DRIFTED", "clean": "IN_SYNC"}
    assert "nested" not in statuses
    assert sleeps  # it waited for the in-progress detection
    found = by_addr(findings)
    assert found["WebSG"].severity == "high"
    assert found["WebSG"].changes[0].after["CidrIp"] == "0.0.0.0/0"  # JSON values decoded
    assert "0.0.0.0/0" in found["WebSG"].explanation
    assert found["WebSG"].location == "app (us-east-1)"
    assert found["ReceiptsBucket"].severity == "low"
    assert found["JobsQueue"].action == dr.DELETED and found["JobsQueue"].severity == "medium"
    assert found["WebhookFunction"].severity == "medium" and found["WebhookFunction"].changes[0].after == 1024
    assert ("drifts", "app", "page2") in cfn.calls


def test_cloudformation_stack_error_does_not_stop_others():
    cfn = FakeCfn({"bad": [], "good": [LAMBDA_DRIFT]}, polls=0, fail={"bad"})
    problems = []
    findings, statuses = dr.run_cloudformation(cfn, ["bad", "good"], "", sleep=lambda s: None, log=lambda *a, **k: None,
                                               problems=problems)
    assert statuses["bad"].startswith("ERROR") and statuses["good"] == "DRIFTED"
    assert len(problems) == 1 and problems[0].startswith("stack bad was not checked")
    assert json.loads(dr.render_json(dr.Report(findings, "cloudformation", "x", incomplete=problems)))["incomplete"] == problems
    assert [f.address for f in findings] == ["WebhookFunction"]


def test_detect_drift_timeout():
    cfn = FakeCfn({"slow": []}, polls=10**6)
    with pytest.raises(TimeoutError):
        dr.detect_drift(cfn, "slow", timeout=10, poll=5, sleep=lambda s: None)


# --- severity -------------------------------------------------------------

@pytest.mark.parametrize("rtype,paths,sev", [
    ("aws_vpc_security_group_ingress_rule", ["cidr_ipv4"], "high"),
    ("aws_s3_bucket_public_access_block", ["block_public_acls"], "high"),
    ("aws_kms_key", ["description"], "high"),
    ("aws_s3_bucket", ["server_side_encryption_configuration[0].rule"], "high"),
    ("aws_lambda_function", ["timeout"], "medium"),
    ("aws_lambda_function", ["tags.Owner", "tags_all.Owner"], "low"),
    ("AWS::S3::Bucket", ["/Tags/0/Value"], "low"),
    ("AWS::S3::Bucket", ["/PublicAccessBlockConfiguration/BlockPublicAcls"], "high"),
    ("AWS::IAM::Role", ["/Tags/0/Value"], "high"),
])
def test_severity(rtype, paths, sev):
    assert dr.classify_severity(rtype, dr.CHANGED, paths) == sev


# --- rendering ---------------------------------------------------------------

@pytest.fixture
def report():
    return dr.Report(dr.load_plan_file(str(FIXTURE)), "terraform", "./infra", generated_at="2026-11-20 10:00 UTC")


def test_markdown(report):
    md = dr.render_markdown(report)
    assert "6 drifted resources** · high: 3 · medium: 2 · low: 1" in md
    assert md.index("HIGH") < md.index("MEDIUM") < md.index("LOW")
    assert "6 of these can be fixed with a pull request in OrchesTerra" in md
    assert md.rstrip().endswith(dr.FOOTER)
    assert "utm_source=drift-skill&utm_medium=oss" in md


def test_no_drift_has_footer_but_no_pr_line():
    for fmt, render in dr.RENDERERS.items():
        if fmt in ("driftignore", "imports"):  # a rules file and Terraform code, not reports
            continue
        out = render(dr.Report([], "terraform", "x"))
        assert "drift-skill" in out, fmt
        assert "pull request in OrchesTerra" not in out, fmt


def test_csv(report):
    rows = list(csv.reader(io.StringIO(dr.render_csv(report))))
    assert rows[0] == dr.CSV_FIELDS
    data = [r for r in rows[1:] if r and not r[0].startswith("#")]
    assert {r[3] for r in data} >= {"aws_security_group.web", "aws_sqs_queue.jobs"}
    assert rows[-1][0].startswith("# Run this daily")


def test_json(report):
    doc = json.loads(dr.render_json(report))
    assert doc["summary"] == {"total": 6, "high": 3, "medium": 2, "low": 1}
    assert doc["findings"][0]["severity"] == "high"
    assert doc["footer"] == dr.FOOTER and "OrchesTerra" in doc["note"]


def test_html_is_self_contained_and_escaped(report):
    report.findings[0].explanation = "<script>alert(1)</script>"
    page = dr.render_html(report)
    assert page.startswith("<!doctype html>")
    assert "<script>alert(1)</script>" not in page and "&lt;script&gt;" in page
    assert "http" not in page.replace(dr.PRODUCT_URL.replace("&", "&amp;"), "").replace(dr.REPO_URL, "")  # no external assets
    assert "prefers-color-scheme:dark" in page


def test_star_line_only_in_human_formats(report):
    assert dr.STAR_LINE in dr.render_markdown(report)
    assert f'<a href="{dr.REPO_URL}">' in dr.render_html(report)
    assert dr.REPO_URL not in json.dumps(json.loads(dr.render_json(report)))


# --- CLI -----------------------------------------------------------------

def test_cli_plan_json_formats(tmp_path, capsys):
    for fmt in ("md", "csv", "json", "html"):
        out = tmp_path / f"r.{fmt}"
        assert dr.main(["terraform", "--plan-json", str(FIXTURE), "-f", fmt, "-o", str(out)]) == 0
        assert out.read_text()
    assert dr.main(["tf", "--plan-json", str(FIXTURE), "--fail-on-drift"]) == 2
    assert "Drift report" in capsys.readouterr().out


class _FakeResponse:
    def __init__(self, doc):
        self._body = json.dumps(doc).encode()

    def read(self):
        return self._body

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


SHARED = {"url": "https://app.orchesterra.in/shared-report/tok123tok123tok123tok123", "token": "tok123tok123tok123tok123",
          "delete_key": "del456", "expires_at": "2027-01-04T10:00:00+00:00"}


def _capture_upload(monkeypatch, response=SHARED):
    import urllib.request
    sent = []

    def fake_urlopen(req, timeout=None):
        sent.append(req)
        if isinstance(response, Exception):
            raise response
        return _FakeResponse(response)

    monkeypatch.setattr(urllib.request, "urlopen", fake_urlopen)
    return sent


def test_share_uploads_the_json_report_and_prints_the_link(capsys, monkeypatch, tmp_path):
    sent = _capture_upload(monkeypatch)
    summary, output = tmp_path / "summary.md", tmp_path / "output.txt"
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(summary))
    monkeypatch.setenv("GITHUB_OUTPUT", str(output))
    assert dr.main(["terraform", "--plan-json", str(FIXTURE), "--share"]) == 0  # not a terminal: no prompt
    assert len(sent) == 1 and sent[0].full_url == dr.SHARE_API and sent[0].get_method() == "POST"
    doc = json.loads(sent[0].data)
    assert doc["tool"] == "cloud-drift-report" and doc["findings"]
    assert sent[0].get_header("User-agent") == f"cloud-drift-report/{dr.__version__}"
    err = capsys.readouterr().err
    assert f"Shared: {SHARED['url']}" in err
    assert "X-Delete-Key: del456" in err and "2027-01-04" in err
    assert SHARED["url"] in summary.read_text()
    assert output.read_text() == f"share-url={SHARED['url']}\n"


def test_share_asks_first_in_a_terminal(capsys, monkeypatch):
    sent = _capture_upload(monkeypatch)
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)
    monkeypatch.setattr(sys.stderr, "isatty", lambda: True)
    monkeypatch.setattr("builtins.input", lambda _prompt: "n")
    assert dr.main(["terraform", "--plan-json", str(FIXTURE), "--share"]) == 0
    assert sent == []
    assert "Nothing was uploaded" in capsys.readouterr().err
    monkeypatch.setattr("builtins.input", lambda _prompt: "y")
    assert dr.main(["terraform", "--plan-json", str(FIXTURE), "--share"]) == 0
    assert len(sent) == 1
    monkeypatch.setattr("builtins.input", lambda _prompt: pytest.fail("asked despite --yes"))
    assert dr.main(["terraform", "--plan-json", str(FIXTURE), "--share", "--yes"]) == 0
    assert len(sent) == 2


def test_share_failure_keeps_the_exit_code(capsys, monkeypatch):
    import urllib.error
    _capture_upload(monkeypatch, urllib.error.URLError("no route"))
    assert dr.main(["terraform", "--plan-json", str(FIXTURE), "--share"]) == 0
    assert dr.main(["terraform", "--plan-json", str(FIXTURE), "--share", "--fail-on-drift"]) == 2
    assert "--share failed" in capsys.readouterr().err


def test_without_share_nothing_is_uploaded(capsys, monkeypatch, tmp_path):
    import socket
    monkeypatch.setattr(socket, "socket", lambda *a, **k: pytest.fail("network used"))
    out = tmp_path / "r.json"
    assert dr.main(["terraform", "--plan-json", str(FIXTURE), "-f", "json", "-o", str(out)]) == 0
    assert f"drop {out} on {dr.IMPORT_URL}" in capsys.readouterr().err


def test_json_output_points_to_the_import_page(capsys, tmp_path):
    md, js = tmp_path / "r.md", tmp_path / "r.json"
    assert dr.main(["terraform", "--plan-json", str(FIXTURE), "-o", str(md), "-o", str(js)]) == 0
    err = capsys.readouterr().err
    assert err.count(dr.IMPORT_URL) == 1 and str(js) in err
    assert dr.main(["terraform", "--plan-json", str(FIXTURE), "-o", str(md)]) == 0
    assert dr.IMPORT_URL not in capsys.readouterr().err  # only for JSON, the format the page reads


def test_cli_error_exit_code(capsys):
    assert dr.main(["terraform", "--plan-json", "/nonexistent.json"]) == 1
    assert "error:" in capsys.readouterr().err


def test_script_runs_standalone():
    script = ROOT / "skills" / "cloud-drift-report" / "scripts" / "drift_report.py"
    proc = subprocess.run([sys.executable, str(script), "terraform", "--plan-json", str(FIXTURE), "-f", "json"],
                          capture_output=True, text=True, env={**os.environ, "PYTHONPATH": ""})
    assert proc.returncode == 0, proc.stderr
    assert json.loads(proc.stdout)["summary"]["total"] == 6


def test_several_outputs_take_their_format_from_the_extension(tmp_path):
    md, html_, js = tmp_path / "r.md", tmp_path / "r.html", tmp_path / "r.json"
    code = dr.main(["terraform", "--plan-json", str(FIXTURE), "-o", str(md), "-o", str(html_), "-o", str(js)])
    assert code == 0
    assert md.read_text().startswith("# Drift report")
    assert html_.read_text().startswith("<!doctype html>")
    assert json.loads(js.read_text())["summary"]["total"] == 6


# --- .driftreport.yml --------------------------------------------------------

def _config_args(tmp_path, monkeypatch, text, argv):
    (tmp_path / ".driftreport.yml").write_text(text)
    monkeypatch.chdir(tmp_path)
    parser = dr.build_parser()
    return dr.apply_config(parser, argv, parser.parse_args(argv))


def test_config_file_sets_flags_and_the_command_line_wins(tmp_path, monkeypatch):
    text = """
format: html
fail-on-drift: true
output: [reports/drift.html]
unmanaged:
  state: [s3://tf-state/prod/, infra/terraform.tfstate]
  region: [us-east-1, eu-west-1]
  workers: 8
cloudformation:
  stack: web
"""
    args, path = _config_args(tmp_path, monkeypatch, text, ["unmanaged"])
    assert path == "./.driftreport.yml"
    assert (args.format, args.fail_on_drift, args.workers) == ("html", True, 8)
    assert args.region == ["us-east-1", "eu-west-1"] and args.output == ["reports/drift.html"]
    assert args.state == ["s3://tf-state/prod/", "infra/terraform.tfstate"]
    assert not hasattr(args, "stack")  # another mode's section is not applied
    # Flags on the command line win, and a repeatable one replaces the file's list.
    args, _ = _config_args(tmp_path, monkeypatch, text, ["scan", "-r", "ap-south-1", "-f", "json", "--workers", "2"])
    assert (args.region, args.format, args.workers) == (["ap-south-1"], "json", 2)
    args, _ = _config_args(tmp_path, monkeypatch, text, ["cfn"])
    assert args.stack == ["web"] and args.format == "html"
    args, path = _config_args(tmp_path, monkeypatch, text, ["unmanaged", "--no-config"])
    assert path is None and args.format == "md" and args.region == []


def test_config_file_mistakes_are_named(tmp_path, monkeypatch, capsys):
    for text, message in (("fail_on_drfit: true\n", "unknown key `fail_on_drfit`"),
                          ("unmanaged:\n  stack: web\n", "`stack` isn't a unmanaged option"),
                          ("format: pdf\n", "format should be one of"),
                          ("strict: yes please\n", "strict should be true or false"),
                          ("- region\n", "not a list")):
        (tmp_path / ".driftreport.yml").write_text(text)
        monkeypatch.chdir(tmp_path)
        assert dr.main(["unmanaged"]) == 1
        assert message in capsys.readouterr().err
    assert dr.main(["unmanaged", "--config", "missing.yml"]) == 1
    assert "config file missing.yml not found" in capsys.readouterr().err


def test_config_paths_are_relative_to_the_file(tmp_path, monkeypatch):
    infra = tmp_path / "infra"
    infra.mkdir()
    (infra / ".driftreport.yml").write_text("terraform:\n  var-file: [prod.tfvars]\noutput: drift.md\n")
    monkeypatch.chdir(tmp_path)
    parser = dr.build_parser()
    argv = ["tf", "--dir", "infra"]
    args, path = dr.apply_config(parser, argv, parser.parse_args(argv))
    assert path == "infra/.driftreport.yml"
    assert args.var_file == ["infra/prod.tfvars"] and args.output == ["infra/drift.md"]


# --- state source and module ------------------------------------------------

MODULE_PLAN = {"format_version": "1.2", "resource_drift": [
    {"address": 'module.network.module.subnets.aws_subnet.private["a.b"]', "module_address": "module.network.module.subnets",
     "type": "aws_subnet", "name": "private",
     "change": {"actions": ["update"], "before": {"id": "subnet-1", "map_public_ip_on_launch": False},
                "after": {"id": "subnet-1", "map_public_ip_on_launch": True}}},
    {"address": "aws_instance.worker", "type": "aws_instance", "name": "worker",
     "change": {"actions": ["update"], "before": {"id": "i-1", "instance_type": "t3.small"},
                "after": {"id": "i-1", "instance_type": "t3.large"}}},
]}


def test_split_address_and_module_of():
    assert dr.split_address('module.a["x.y"].aws_s3_bucket.b[0]') == ["module", 'a["x.y"]', "aws_s3_bucket", "b[0]"]
    assert dr.module_of('module.a["x.y"].module.b.aws_s3_bucket.c') == 'module.a["x.y"].module.b'
    assert dr.module_of("aws_s3_bucket.c") == ""
    log = [json.dumps({"type": "resource_drift", "change": {"action": "update", "resource": {
        "addr": "module.db.aws_db_instance.main", "module": "module.db", "resource_type": "aws_db_instance"}}})]
    assert dr.parse_json_log(log)[0].module == "module.db"


def _tf_dir(tmp_path, backend, workspace=None):
    (tmp_path / "main.tf").write_text(f'terraform {{\n  {backend}\n}}\n\nresource "aws_instance" "worker" {{\n}}\n')
    (tmp_path / ".terraform").mkdir()
    if workspace:
        (tmp_path / ".terraform" / "environment").write_text(workspace)
    return str(tmp_path)


def test_state_source_of_backends(tmp_path, monkeypatch):
    monkeypatch.delenv("TF_WORKSPACE", raising=False)
    (tmp_path / "s3").mkdir()
    s3 = _tf_dir(tmp_path / "s3", 'backend "s3" {\n    bucket = "acme-tf"\n    key = "net/terraform.tfstate"\n  }', "prod")
    assert dr.state_source_of(s3) == "s3://acme-tf/env:/prod/net/terraform.tfstate"
    (tmp_path / "s3" / ".terraform" / "environment").write_text("default")
    assert dr.state_source_of(s3) == "s3://acme-tf/net/terraform.tfstate"
    (tmp_path / "hcp").mkdir()
    hcp = _tf_dir(tmp_path / "hcp", 'cloud {\n    organization = "acme"\n    workspaces {\n      name = "net-prod"\n    }\n  }')
    assert dr.state_source_of(hcp) == "app.terraform.io/acme/net-prod"
    (tmp_path / "local").mkdir()
    local = _tf_dir(tmp_path / "local", "", "dev")
    monkeypatch.chdir(tmp_path)
    assert dr.state_source_of(local) == os.path.join("local", "terraform.tfstate.d", "dev", "terraform.tfstate")


def test_reports_show_state_source_and_module():
    findings = dr.parse_plan_json(MODULE_PLAN, location="./infra")
    for f in findings:
        f.state_source = "s3://acme-tf/env:/prod/terraform.tfstate"
    r = dr.Report(findings, "terraform", "./infra")
    md = dr.render_markdown(r)
    assert "in state: s3://acme-tf/env:/prod/terraform.tfstate, module.network.module.subnets" in md
    assert "in state: s3://acme-tf/env:/prod/terraform.tfstate |" in md  # root module: no module named
    assert "in state: s3://acme-tf/env:/prod/terraform.tfstate, module.network.module.subnets" in dr.render_html(r)
    doc = json.loads(dr.render_json(r))
    sub = next(f for f in doc["findings"] if f["type"] == "aws_subnet")
    assert (sub["state_source"], sub["module"]) == ("s3://acme-tf/env:/prod/terraform.tfstate",
                                                    "module.network.module.subnets")
    assert "kind" not in sub
    rows = list(csv.DictReader(io.StringIO(dr.render_csv(r))))
    assert rows[0]["state_source"] == "s3://acme-tf/env:/prod/terraform.tfstate"
    cfn = dr.Finding("cloudformation", "stack (us-east-1)", "Bucket", "AWS::S3::Bucket", dr.DELETED)
    assert "state_source" not in json.loads(dr.render_json(dr.Report([cfn], "cloudformation", "x")))["findings"][0]


# --- SARIF ----------------------------------------------------------------------

def _check_sarif_shape(doc):
    """The parts of the SARIF 2.1.0 schema GitHub code scanning relies on."""
    assert doc["version"] == "2.1.0" and doc["$schema"].endswith("sarif-2.1.0.json")
    (run,) = doc["runs"]
    driver = run["tool"]["driver"]
    assert driver["name"] == "cloud-drift-report" and driver["version"] == dr.__version__
    ids = [rule["id"] for rule in driver["rules"]]
    assert len(ids) == len(set(ids))
    for rule in driver["rules"]:
        assert rule["shortDescription"]["text"] and rule["fullDescription"]["text"]
        assert rule["defaultConfiguration"]["level"] in ("error", "warning", "note")
    for res in run["results"]:
        assert ids[res["ruleIndex"]] == res["ruleId"]
        assert res["level"] in ("error", "warning", "note", "none")
        assert isinstance(res["message"]["text"], str) and res["message"]["text"]
        assert res["locations"], "GitHub rejects results without a location"
        for loc in res["locations"]:
            uri = loc["physicalLocation"]["artifactLocation"]["uri"]
            assert isinstance(uri, str) and uri and not uri.startswith("/")
            if "region" in loc["physicalLocation"]:
                assert loc["physicalLocation"]["region"]["startLine"] >= 1
            for logical in loc.get("logicalLocations", []):
                assert logical["name"]
        assert all(isinstance(v, str) and v for v in res["partialFingerprints"].values())
    return run


def test_sarif_shape_levels_and_stable_fingerprints(report):
    run = _check_sarif_shape(json.loads(dr.render_sarif(report)))
    by_addr = {r["properties"]["address"]: r for r in run["results"]}
    sg = by_addr["aws_security_group.web"]
    assert sg["ruleId"] == "drift/changed-outside-iac" and sg["level"] == "error"
    assert "0.0.0.0/0" in sg["message"]["text"] and sg["message"]["text"].startswith("HIGH: aws_security_group.web")
    assert by_addr["aws_s3_bucket.logs"]["level"] == "note"
    assert by_addr["aws_sqs_queue.jobs"]["ruleId"] == "drift/deleted-outside-iac"
    later = dr.Report(dr.load_plan_file(str(FIXTURE)), "terraform", "./infra", generated_at="2026-12-01 10:00 UTC")
    later.findings[0].explanation = "worded differently"
    again = {r["properties"]["address"]: r["partialFingerprints"] for r in json.loads(dr.render_sarif(later))["runs"][0]["results"]}
    assert again == {a: r["partialFingerprints"] for a, r in by_addr.items()}
    assert len({json.dumps(v) for v in again.values()}) == len(again)


def test_sarif_points_at_the_declaring_tf_file(tmp_path, monkeypatch):
    (tmp_path / "main.tf").write_text('# web tier\n\nresource "aws_instance" "worker" {\n  instance_type = "t3.small"\n}\n')
    mod = tmp_path / "modules" / "subnets"
    mod.mkdir(parents=True)
    (mod / "subnets.tf").write_text('variable "x" {}\n\nresource  "aws_subnet"   "private" {\n}\n')
    (tmp_path / ".terraform" / "modules").mkdir(parents=True)
    (tmp_path / ".terraform" / "modules" / "modules.json").write_text(json.dumps({"Modules": [
        {"Key": "", "Dir": "."}, {"Key": "network", "Dir": "modules/network"},
        {"Key": "network.subnets", "Dir": "modules/subnets"}]}))
    monkeypatch.chdir(tmp_path)
    r = dr.Report(dr.parse_plan_json(MODULE_PLAN, location=str(tmp_path)), "terraform", str(tmp_path), code_dir=str(tmp_path))
    run = _check_sarif_shape(json.loads(dr.render_sarif(r)))
    locs = {res["properties"]["address"]: res["locations"][0]["physicalLocation"] for res in run["results"]}
    assert locs["aws_instance.worker"] == {"artifactLocation": {"uri": "main.tf"}, "region": {"startLine": 3}}
    assert locs['module.network.module.subnets.aws_subnet.private["a.b"]'] == {
        "artifactLocation": {"uri": "modules/subnets/subnets.tf"}, "region": {"startLine": 3}}
    # without modules.json, a module resource is found only when one file under the directory declares it
    (tmp_path / ".terraform" / "modules" / "modules.json").unlink()
    assert dr.find_declaration(str(tmp_path), 'module.network.module.subnets.aws_subnet.private["a.b"]') == (
        str(mod / "subnets.tf"), 3)
    (tmp_path / "other.tf").write_text('resource "aws_subnet" "private" {}\n')
    assert dr.find_declaration(str(tmp_path), "module.network.aws_subnet.private") is None


def test_sarif_for_resources_outside_the_repository():
    cfn = dr.finalize(dr.Finding("cloudformation", "payments (us-east-1)", "Queue", "AWS::SQS::Queue", dr.DELETED,
                                 physical_id="https://sqs/q"))
    aws = dr.finalize(dr.Finding("aws", "us-east-1", "acme-tmp", "aws_s3_bucket", dr.UNMANAGED,
                                 physical_id="arn:aws:s3:::acme-tmp"))
    owned = dr.finalize(dr.Finding("aws", "global", "AWSServiceRoleForSupport", "aws_iam_role", dr.UNMANAGED,
                                   physical_id="arn:aws:iam::1:role/x", kind="aws-created"))
    remote = dr.finalize(dr.Finding("terraform", "/nonexistent/infra", "aws_s3_bucket.b", "aws_s3_bucket", dr.DELETED,
                                    state_source="s3://acme-tf/terraform.tfstate"))
    for f, rule in ((cfn, "drift/deleted-outside-iac"), (aws, "drift/not-in-iac"), (owned, "drift/aws-created"),
                    (remote, "drift/deleted-outside-iac")):
        run = _check_sarif_shape(json.loads(dr.render_sarif(dr.Report([f], f.source, "x"))))
        (res,) = run["results"]
        assert res["ruleId"] == rule
        assert res["locations"][0]["logicalLocations"][0]["fullyQualifiedName"] == (
            f.address if f.source == "terraform" else f.physical_id)
    assert dr.render_sarif(dr.Report([aws], "aws", "x")).count('"uri": "aws/us-east-1/aws_s3_bucket"') == 1


def test_cli_sarif_from_extension_and_flag(tmp_path):
    out = tmp_path / "report.sarif"
    assert dr.main(["terraform", "--plan-json", str(FIXTURE), "-o", str(out)]) == 0
    _check_sarif_shape(json.loads(out.read_text()))
    plain = tmp_path / "r.out"
    assert dr.main(["terraform", "--plan-json", str(FIXTURE), "-f", "sarif", "-o", str(plain)]) == 0
    assert json.loads(plain.read_text())["version"] == "2.1.0"
