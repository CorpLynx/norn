"""Static checks of deploy/terraform (W9). Nothing here contacts AWS."""

import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
TF = ROOT / "deploy" / "terraform"
MOD = TF / "modules" / "norn-readonly-role"

ROOT_FILES = [
    "versions.tf", "providers.tf", "variables.tf", "locals.tf", "vpc.tf", "eks.tf", "iam.tf",
    "ecr.tf", "outputs.tf", "terraform.tfvars.example", ".gitignore", "README.md",
]
MOD_FILES = ["versions.tf", "variables.tf", "main.tf", "outputs.tf"]


def _tf_files():
    return [p for p in TF.rglob("*.tf") if ".terraform" not in p.parts]


def _text(path):
    return Path(path).read_text()


def test_required_files_exist():
    for name in ROOT_FILES:
        assert (TF / name).is_file(), name
    for name in MOD_FILES:
        assert (MOD / name).is_file(), name


def test_no_account_ids_or_secrets_in_tf():
    for p in _tf_files():
        t = _text(p)
        assert not re.search(r"(?<![0-9])[0-9]{12}(?![0-9])", t), p
        assert not re.search(r"AKIA[0-9A-Z]{16}", t), p
        assert not re.search(r"(?i)(secret|password|token)\s*=\s*\"[^\"]+\"", t), p


def test_example_uses_placeholders_only():
    t = _text(TF / "terraform.tfvars.example")
    assert not re.search(r"AKIA[0-9A-Z]{16}", t)
    for acct in re.findall(r"(?<![0-9])[0-9]{12}(?![0-9])", t):
        assert len(set(acct)) <= 3, acct  # 111111111111 style, not a real id


def test_pod_identity_association_names():
    t = _text(TF / "iam.tf")
    assert 'resource "aws_eks_pod_identity_association"' in t
    assert re.search(r'namespace\s*=\s*local\.namespace', t)
    assert re.search(r'service_account\s*=\s*local\.service_account', t)
    loc = _text(TF / "locals.tf")
    assert re.search(r'namespace\s*=\s*"norn-central"', loc)
    assert re.search(r'service_account\s*=\s*"norn-central"', loc)
    assert re.search(r"disable_session_tags\s*=\s*true", t)


def test_hub_role_trusts_pod_identity_service():
    t = _text(TF / "iam.tf")
    assert "pods.eks.amazonaws.com" in t
    assert '"sts:AssumeRole", "sts:TagSession"' in t
    assert "role/NornReadOnly" in t
    assert "aws:ResourceOrgID" in t


def test_spoke_module_reads_repo_policy_file():
    t = _text(MOD / "main.tf")
    m = re.search(r'file\("\$\{path\.module\}/([^"]+)"\)', t)
    assert m, "policy must come from file()"
    target = (MOD / m.group(1)).resolve()
    assert target == (ROOT / "iam" / "norn-readonly-policy.json").resolve()
    assert target.is_file()
    assert "sts:ExternalId" in t


def test_no_kubernetes_or_helm_providers():
    for p in _tf_files():
        t = _text(p)
        assert not re.search(r'provider\s+"(kubernetes|helm)"', t), p
        assert "hashicorp/kubernetes" not in t and "hashicorp/helm" not in t, p


def test_versions_pinned_with_pessimistic_operator():
    assert re.search(r'required_version\s*=\s*">= 1\.9', _text(TF / "versions.tf"))
    for p in _tf_files():
        t = _text(p)
        for m in re.finditer(r'^\s*version\s*=\s*"([^"]+)"', t, re.M):
            assert m.group(1).startswith("~>"), (p, m.group(1))
    assert re.search(r'version\s*=\s*"~> 6\.0"', _text(TF / "versions.tf"))
    assert re.search(r'version\s*=\s*"~> 21\.0"', _text(TF / "eks.tf"))
    assert re.search(r'version\s*=\s*"~> 6\.0"', _text(TF / "vpc.tf"))


def test_gitignore_covers_state_and_tfvars():
    t = _text(TF / ".gitignore")
    for needle in (".terraform/", "*.tfstate", "*.tfvars", "!terraform.tfvars.example"):
        assert needle in t


def _run(cmd, cwd):
    return subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, timeout=300)


@pytest.mark.skipif(shutil.which("terraform") is None, reason="terraform not on PATH")
def test_terraform_fmt_check():
    r = _run(["terraform", "fmt", "-check", "-recursive"], TF)
    assert r.returncode == 0, r.stdout + r.stderr


@pytest.mark.skipif(
    os.environ.get("NORN_TF_VALIDATE") != "1" or shutil.which("terraform") is None,
    reason="set NORN_TF_VALIDATE=1 (and have terraform) to validate",
)
def test_terraform_validate():
    # init -backend=false only downloads providers and modules; validate is offline.
    for d in (TF, MOD):
        r = _run(["terraform", "init", "-backend=false", "-input=false"], d)
        assert r.returncode == 0, r.stdout + r.stderr
        r = _run(["terraform", "validate"], d)
        assert r.returncode == 0, r.stdout + r.stderr
