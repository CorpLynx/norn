"""Offline checks of the Norn Central deployment files (deploy/, no cluster, no docker)."""
import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parent.parent
DEPLOY = ROOT / "deploy"


def _yaml_files():
    return sorted(p for p in DEPLOY.rglob("*.yaml") if "terraform" not in p.parts)


def _docs(path):
    return [d for d in yaml.safe_load_all(path.read_text()) if d]


def _all_docs(*parts):
    out = []
    for p in (DEPLOY / "k8s" / Path(*parts)).glob("*.yaml"):
        out += _docs(p)
    return out


def _kind(docs, kind):
    return [d for d in docs if d.get("kind") == kind]


def _deployment():
    return _kind(_all_docs("base"), "Deployment")[0]


def _containers():
    spec = _deployment()["spec"]["template"]["spec"]
    return {c["name"]: c for c in spec["containers"]}


def test_every_yaml_parses():
    files = _yaml_files()
    assert len(files) >= 10
    for p in files:
        _docs(p)


def test_no_latest_tag():
    for p in DEPLOY.rglob("*"):
        if p.is_file() and "terraform" not in p.parts:
            assert ":latest" not in p.read_text(), p


def test_deployment_shape():
    dep = _deployment()
    assert dep["spec"]["replicas"] == 1
    assert dep["spec"]["strategy"]["type"] == "Recreate"
    assert set(_containers()) == {"norn-central", "oauth2-proxy"}


def test_security_context():
    for c in _containers().values():
        sc = c["securityContext"]
        assert sc["runAsNonRoot"] is True
        assert sc["readOnlyRootFilesystem"] is True
        assert sc["allowPrivilegeEscalation"] is False
        assert sc["capabilities"]["drop"] == ["ALL"]
        assert sc["seccompProfile"]["type"] == "RuntimeDefault"


def test_probes_and_env():
    c = _containers()
    for name in ("readinessProbe", "livenessProbe"):
        cmd = c["norn-central"][name]["exec"]["command"]
        assert cmd[:2] == ["python", "-c"] and "127.0.0.1:8765/healthz" in cmd[2]
        assert c["oauth2-proxy"][name]["httpGet"] == {"path": "/ping", "port": 4180}
    env = {e["name"]: e["value"] for e in c["norn-central"]["env"]}
    assert env["NORN_AUDIT_STDOUT"] == "1"
    assert env["NORN_AUDIT_LOG"].startswith("/var/lib/norn-central/")
    assert "AWS_REGION" in env
    assert "@sha256:" in c["oauth2-proxy"]["image"]
    vols = {v["name"]: v for v in _deployment()["spec"]["template"]["spec"]["volumes"]}
    assert vols["tmp"]["emptyDir"] == {}


def test_service_ingress_policy_pvc():
    docs = _all_docs("base")
    svc = _kind(docs, "Service")[0]
    assert [p["port"] for p in svc["spec"]["ports"]] == [4180]
    ann = _kind(docs, "Ingress")[0]["metadata"]["annotations"]
    assert ann["nginx.ingress.kubernetes.io/proxy-read-timeout"] == "180"
    assert ann["nginx.ingress.kubernetes.io/proxy-send-timeout"] == "180"
    np = _kind(docs, "NetworkPolicy")[0]
    assert set(np["spec"]["policyTypes"]) == {"Ingress", "Egress"}
    assert np["spec"]["ingress"][0]["ports"][0]["port"] == 4180
    pvc = _kind(docs, "PersistentVolumeClaim")[0]["spec"]
    assert pvc["accessModes"] == ["ReadWriteOnce"]
    assert pvc["resources"]["requests"]["storage"] == "10Gi"
    assert _kind(docs, "Namespace")[0]["metadata"]["name"] == "norn-central"
    assert _kind(docs, "ServiceAccount")[0]["metadata"]["name"] == "norn-central"
    assert "annotations" not in _kind(_all_docs("overlays", "eks-auto"), "StorageClass")[0]["metadata"]


def test_central_config_sample_parses():
    cm = next(d for d in _kind(_all_docs("base"), "ConfigMap") if d["metadata"]["name"] == "norn-central-config")
    cfg = yaml.safe_load(cm["data"]["central.yaml"])
    assert cfg["auth"]["mode"] == "proxy-oidc"
    assert cfg["port"] == 8765


def test_eks_overlay_files():
    docs = _all_docs("overlays", "eks-auto")
    sc = _kind(docs, "StorageClass")[0]
    assert sc["metadata"]["name"] == "norn-gp3"
    assert sc["provisioner"] == "ebs.csi.eks.amazonaws.com"
    assert sc["volumeBindingMode"] == "WaitForFirstConsumer"
    assert _kind(docs, "IngressClassParams")[0]["spec"]["scheme"] == "internal"
    assert _kind(docs, "IngressClass")[0]["spec"]["controller"] == "eks.amazonaws.com/alb"


def test_spoke_policy_matches_norn_readonly_policy():
    want = json.loads((ROOT / "iam" / "norn-readonly-policy.json").read_text())["Statement"]
    want_actions = sorted(a for s in want for a in s["Action"])
    tpl = yaml.safe_load((DEPLOY / "iam" / "spoke-role.yaml").read_text())
    stmts = tpl["Resources"]["NornReadOnlyRole"]["Properties"]["Policies"][0]["PolicyDocument"]["Statement"]
    assert sorted(a for s in stmts for a in s["Action"]) == want_actions


def test_hub_role_parses():
    tpl = yaml.safe_load((DEPLOY / "iam" / "hub-role.yaml").read_text())
    stmt = tpl["Resources"]["HubRole"]["Properties"]["Policies"][0]["PolicyDocument"]["Statement"][0]
    assert stmt["Resource"] == "arn:aws:iam::*:role/NornReadOnly"
    assert stmt["Action"] == "sts:AssumeRole"


def test_oauth2_proxy_cfg():
    text = (DEPLOY / "oauth2-proxy.cfg").read_text()
    for line in (
        "pass_user_headers = false",
        "insecure_oidc_skip_nonce = false",
        'upstreams = ["http://127.0.0.1:8765"]',
        'upstream_timeout = "180s"',
        "pass_authorization_header = true",
        'skip_auth_routes = ["^/healthz$"]',
    ):
        assert line in text
    # the ConfigMap copy must carry the same settings
    cm = next(d for d in _kind(_all_docs("base"), "ConfigMap") if d["metadata"]["name"] == "oauth2-proxy-config")
    cfg = {ln.strip() for ln in cm["data"]["oauth2-proxy.cfg"].splitlines()}
    cfg_file = {ln.strip() for ln in text.splitlines() if ln.strip() and not ln.startswith("#")}
    assert cfg == cfg_file


def test_dockerfile():
    text = (DEPLOY / "Dockerfile").read_text()
    assert len(re.findall(r"^FROM ", text, re.M)) >= 2
    assert re.search(r"^USER 10001", text, re.M)
    assert 'ENTRYPOINT ["norn-central"]' in text
    assert 'CMD ["serve", "-c", "/etc/norn-central/central.yaml"]' in text
    assert "pip install" in text and ".[central]" in text
    assert "apt-get" not in text and "gcc" not in text


@pytest.mark.skipif(shutil.which("kubectl") is None, reason="kubectl not installed")
@pytest.mark.parametrize("path", ["k8s/base", "k8s/overlays/eks-auto"])
def test_kustomize_builds_offline(path):
    r = subprocess.run(
        ["kubectl", "kustomize", str(DEPLOY / path)], capture_output=True, text=True, timeout=60
    )
    assert r.returncode == 0, r.stderr
    assert "kind: Deployment" in r.stdout
