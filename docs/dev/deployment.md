# Norn Central: deployment

This guide explains what is in `deploy/` and how the pieces fit. The step list for an operator is
[deploy/README.md](../../deploy/README.md) and [deploy/terraform/README.md](../../deploy/terraform/README.md). The
program itself is described in central.md.

**Nothing here has been run against real AWS.** No `terraform plan` or `apply`, no `docker build`, no image push, no
`kubectl apply`, no CloudFormation stack and no Entra app exist. What was checked is offline only: the tests in
`tests/test_central_deploy.py` and `tests/test_central_terraform.py` (manifests parse, security contexts, probes, no
`:latest` tags, the spoke policy equals `iam/norn-readonly-policy.json`, namespace and service account names agree),
`terraform fmt`, and (by the lock files in the tree) `terraform init -backend=false`. Treat every value below as
unproven until a first deployment has been done, and expect to fix things on that first run.

## 1. The container image

[deploy/Dockerfile](../../deploy/Dockerfile), built from the repository root:
`docker build -f deploy/Dockerfile -t <registry>/norn-central:<tag> .`

- Two stages on `python:3.12-slim`. The first creates a virtualenv at `/opt/norn` and runs `pip install ".[central]"`
  (Norn plus PyJWT). The second copies only that virtualenv, so no compiler and no pip cache are in the final image.
- It runs as user `10001:10001` with working directory `/tmp`. The entry point is `norn-central`, the default command is
  `serve -c /etc/norn-central/central.yaml`. The job runner starts `python -m norn` from the same virtualenv, so one
  image holds both programs.
- [deploy/Dockerfile.dockerignore](../../deploy/Dockerfile.dockerignore) keeps the build context to `pyproject.toml`,
  `README.md`, `THIRD_PARTY.md` and `src/`. Local state, tests and the virtualenv never enter the image.
- The `FROM` lines are not pinned by digest yet. The comment above each is a placeholder (`@sha256:<digest>`) to fill in
  before a release build.

## 2. The kustomize base

[deploy/k8s/base/](../../deploy/k8s/base/) is the proxy-oidc deployment in namespace `norn-central`. Apply an overlay,
not the base (the base has nginx-style ingress annotations and placeholder values).

| File | What it is |
|---|---|
| `namespace.yaml`, `serviceaccount.yaml` | namespace and ServiceAccount `norn-central`, token not mounted; no IRSA annotation (Pod Identity needs none; the file shows the annotation for IRSA) |
| `pvc.yaml` | 10 Gi ReadWriteOnce claim `norn-central-data`, mounted at `/var/lib/norn-central` |
| `configmap-central.yaml` | `central.yaml` for proxy-oidc: public URL, Entra issuer, audience, JWKS URL, role map, limits, schedules |
| `configmap-inventory.yaml` | a sample Norn inventory, mounted at `/etc/norn/inventory.yaml`. It holds names of credential variables only |
| `configmap-oauth2-proxy.yaml` | a copy of [oauth2-proxy.cfg](../../deploy/oauth2-proxy.cfg); keep the two in step |
| `secret-example.yaml` | placeholders for `norn-device-credentials` and `oauth2-proxy-secrets`. It is in the kustomization only so the manifests build; remove it once the real Secrets exist |
| `secret-users-example.yaml` | placeholder for `norn-central-users` (local mode). In no kustomization |
| `deployment.yaml` | one pod, two containers (below) |
| `service.yaml`, `ingress.yaml` | Service on 4180; an nginx-flavoured Ingress that the EKS overlay rewrites |
| `networkpolicy.yaml` | default-deny in both directions, then the allowed paths (section 5) |

The deployment:

- `replicas: 1` and `strategy: Recreate`. SQLite and in-memory run state allow one replica only, and a ReadWriteOnce
  volume must not be open in two pods during a rollout.
- Pod security: `runAsNonRoot`, user and group 10001, `fsGroup: 10001` (so the Secret mounts at mode 0440 are
  readable), `seccompProfile: RuntimeDefault`. Each container: read-only root filesystem, no privilege escalation, all
  capabilities dropped. `/tmp` is an `emptyDir`.
- `norn-central` container: args `serve -c /etc/norn-central/central.yaml`; env `NORN_AUDIT_STDOUT=1` (the audit trail
  goes to the pod log), `NORN_AUDIT_LOG` on the volume, `AWS_REGION`; device credentials as env from Secret
  `norn-device-credentials` (`envFrom`). Credentials are never in the inventory or the config (rule 4 of AGENTS.md, C12).
- Probes: Norn Central listens on loopback, which the kubelet cannot reach over HTTP, so its probes are `exec` running
  `python -c` against `http://127.0.0.1:8765/healthz`. oauth2-proxy uses `httpGet /ping` on 4180.
- `oauth2-proxy` container: pinned by digest in principle, but the digest in the file is all zeros, a placeholder that
  must be replaced. It is the only container with a port; the Service targets 4180. That is C3: the sidecar is the only
  route into the pod.
- The image is `norn-central:0.0.0-placeholder`; overlays replace it.

[deploy/oauth2-proxy.cfg](../../deploy/oauth2-proxy.cfg): provider `entra-id`, PKCE (`S256`), secrets from files under
`/secrets` (never inline), `upstreams` to `http://127.0.0.1:8765` with `upstream_timeout = "180s"` (the default 30 s would
cut off a trace that takes its full 120 s deadline), `pass_authorization_header = true` (this is what hands Norn Central
the ID token to verify) and `pass_user_headers = false`. `skip_auth_routes` lets `/healthz` through.

## 3. Overlays and the local-auth component

**`eks-auto`** ([deploy/k8s/overlays/eks-auto/](../../deploy/k8s/overlays/eks-auto/)) makes the base fit EKS Auto Mode:

- `storageclass.yaml`: StorageClass `norn-gp3`, provisioner `ebs.csi.eks.amazonaws.com`, gp3, encrypted,
  `WaitForFirstConsumer`, reclaim policy `Retain`. A patch points the PVC at it.
- `ingressclass.yaml`: an `IngressClassParams` (`scheme: internal`, the ACM certificate ARN) and an `IngressClass`
  `norn-alb` with controller `eks.amazonaws.com/alb`.
- The Ingress annotations are replaced: `target-type: ip`, health check `/ping` on 4180, idle timeout 180 s (a trace may
  run 120 s; the ALB default is 60), HTTPS on 443 only. `ingressClassName: norn-alb` is added.
- The NetworkPolicy is patched: ingress on 4180 is allowed from the VPC CIDR `10.60.0.0/16` instead of an
  ingress-controller namespace, because ALB IP-target traffic comes from VPC addresses. Egress gains HTTPS to the VPC
  CIDR, for interface endpoints (STS, EC2).
- `images:` rewrites `norn-central` to `<account-id>.dkr.ecr.<region>.amazonaws.com/norn-central` with a tag.

**`local-auth`** ([deploy/k8s/components/local-auth/](../../deploy/k8s/components/local-auth/)) is a kustomize Component
for name-and-password sign-in (D28, spec 16.8):

- `remove-oauth2-proxy.yaml` deletes the sidecar container, its two volumes, the proxy ConfigMap and its Secret.
- `configmap-central.yaml` replaces `central.yaml`: `auth.mode: local`, `listen: 0.0.0.0`, `trusted_proxies`, the users
  file path, `session_hours` and `idle_minutes`. This is C3's one exception, and it holds only because the
  NetworkPolicy admits just the VPC.
- Patches add container port 8765, mount Secret `norn-central-users` as a directory at `/etc/norn-central/users` (never
  `subPath`, which would never see Secret updates; `defaultMode: 0440`), point the Service and the Ingress backend at
  8765, set the ALB health check to `/healthz` on 8765, and change the NetworkPolicy ingress port to 8765.

**`eks-auto-local`** is `eks-auto` plus that component. Set the image and certificate in `eks-auto`, as for proxy-oidc.
Check either overlay offline with `kubectl kustomize deploy/k8s/overlays/<name>`.

## 4. IAM

Norn reaches AWS in two hops (D26). The pod runs as a **hub role**. For each account it reads, it assumes a **spoke
role** `NornReadOnly`. The hub can do nothing else.

**Hub role** (`${cluster_name}-hub` in Terraform, `NornCentralHub` in [hub-role.yaml](../../deploy/iam/hub-role.yaml)):
its only permission is `sts:AssumeRole` on `arn:aws:iam::<account>:role/NornReadOnly`, in the listed accounts (Terraform)
or `*` (CloudFormation), narrowed by `aws:ResourceOrgID` when an organization id is given.

**Spoke role** ([spoke-role.yaml](../../deploy/iam/spoke-role.yaml) as a StackSet, or the Terraform module
[modules/norn-readonly-role](../../deploy/terraform/modules/norn-readonly-role/main.tf)): the read-only actions in
`iam/norn-readonly-policy.json` (EC2 and load balancer `Describe*`, `SearchTransitGatewayRoutes` and similar), trusted by
the hub role ARN with an `sts:ExternalId` condition. The same value must be set as `external_id_env` in the Norn
inventory (`NORN_AWS_EXTERNAL_ID` in the sample) and kept in the device-credentials Secret. Norn's own guard
(`norn.readonly`, see safety.md) refuses everything outside a read-only allowlist, so this role is the second lock,
not the first.

**Pod Identity or IRSA.** Pod Identity is the default and what Terraform builds. EKS hands the pod credentials over HTTP
from the node agent, which is not an STS API call, so Norn needed no change. The trust is `pods.eks.amazonaws.com`
(`sts:AssumeRole`, `sts:TagSession`), tied to namespace `norn-central` and service account `norn-central` by an
`aws_eks_pod_identity_association` with session tags disabled (Norn does not use them, and they are transitive). With
tags off the spoke trust needs only `sts:AssumeRole`; the CloudFormation parameter `SessionTagsEnabled` and the module
variable `allow_session_tag` exist for the other case. IRSA is the alternative (the CloudFormation hub template, parameter
`TrustType: IRSA`, plus the `eks.amazonaws.com/role-arn` annotation on the ServiceAccount). With IRSA botocore trades the
pod's web identity token for credentials with `sts:AssumeRoleWithWebIdentity`, which is why the base session has its own
guard that allows that one call (D26, `readonly.install_aws_base_guard`). Per-account sessions still refuse it.

## 5. The NetworkPolicy

`base/networkpolicy.yaml` selects the pod and denies everything not listed.

- **Ingress:** one rule, to the sidecar's port 4180 (8765 in local mode), from the ingress controller's namespace in the
  base and from the VPC CIDR in the EKS overlays.
- **Egress:** DNS to `kube-system`; HTTPS (443) to public addresses outside the RFC 1918 ranges (Entra, AWS APIs, SCM),
  which you should narrow if you can; SSH (22) and HTTPS (443) to the device networks, whose CIDRs in the base are
  documentation placeholders (`192.0.2.0/24`, `198.51.100.0/24`); and, from the EKS overlay, HTTPS to the VPC.

A NetworkPolicy only works if the cluster enforces it; check that on EKS Auto Mode before relying on it.

## 6. Terraform

[deploy/terraform/](../../deploy/terraform/) builds the cluster, identity and registry. It has no Kubernetes or Helm
provider, so there is no two-phase apply: everything inside the cluster is kustomize.

| File | What it holds |
|---|---|
| `versions.tf` | Terraform `>= 1.9`, AWS provider `~> 6.0`, and a commented-out S3 backend |
| `providers.tf`, `locals.tf` | provider and default tags; account id, AZs, namespace and service account names (must match `deploy/k8s`), spoke account list, access entries |
| `vpc.tf` | `terraform-aws-modules/vpc/aws ~> 6.0`: three AZs, one NAT gateway, ELB discovery tags. Skipped when `vpc_id` is set |
| `eks.tf` | `terraform-aws-modules/eks/aws ~> 21.0`: Auto Mode with the `general-purpose` pool, private endpoint, KMS secret encryption, control-plane logs, access entries only |
| `iam.tf` | hub role, its policy (with preconditions), the Pod Identity association, optional local `NornReadOnly` |
| `ecr.tf` | repository `norn-central`: immutable tags, scan on push, last 20 images |
| `outputs.tf` | cluster name and endpoint, region, ECR URL, hub role ARN, the `update-kubeconfig` command |
| `modules/norn-readonly-role/` | `NornReadOnly` for one account; reads the policy from the repository-root `iam/norn-readonly-policy.json` |

Variables ([variables.tf](../../deploy/terraform/variables.tf), example in `terraform.tfvars.example`):

| Variable | Default | Notes |
|---|---|---|
| `region` | `us-east-1` | |
| `cluster_name` | `norn-central` | prefixes names; changing it replaces the cluster |
| `kubernetes_version` | `1.34` | one minor version at a time |
| `tags` | `{}` | added to every taggable resource |
| `vpc_cidr` | `10.60.0.0/16` | the EKS overlay's CIDRs assume this value |
| `vpc_id`, `private_subnet_ids` | null, `[]` | use an existing network; subnets need two AZs and the `internal-elb` tag |
| `public_access_cidrs` | `[]` | empty keeps the API private; `0.0.0.0/0` is refused |
| `admin_principal_arns` | `[]` | gets cluster-admin by access entry; the creator is not admin. Leave it empty and nobody can run `kubectl` |
| `spoke_account_ids` | `[]` | where the hub may assume `NornReadOnly`; the hub role refuses to exist with none |
| `organization_id` | null | adds `aws:ResourceOrgID` to the hub policy |
| `external_id` | null (sensitive) | required with `create_local_spoke_role` |
| `create_local_spoke_role` | `false` | also make `NornReadOnly` in the cluster's account |
| `ecr_repository_name`, `log_retention_days` | `norn-central`, `30` | |

Not in Terraform: anything inside the cluster, the ACM certificate and DNS, and the identity provider. State is local
unless you fill in the backend block. A `.terraform.lock.hcl` is committed; `.gitignore` excludes state, `*.tfvars` and
plans. Check offline with `terraform fmt -check -recursive` in `deploy/terraform`, and `terraform init -backend=false`
then `terraform validate`. Do not run `plan` or `apply` until you mean to build it.

## 7. First deployment, step by step

Written from the files, not from a run. Order matters.

1. **Decide the sign-in mode.** `eks-auto` is Entra through oauth2-proxy and needs an Entra app. `eks-auto-local` is
   name and password and needs none. Both use the same cluster and image.
2. **Terraform.** `cp terraform.tfvars.example terraform.tfvars` and fill in `admin_principal_arns`, `spoke_account_ids`
   and, if you use it, `organization_id`. For a spoke in the cluster's own account set `create_local_spoke_role` and a
   long random `external_id`. Then `terraform init`, review `plan`, `apply`.
3. **Spoke roles** in every other account: the module with a provider alias, or the CloudFormation StackSet
   (`spoke-role.yaml`; parameters `HubRoleArn` from the `hub_role_arn` output and the same external id). Add each account
   id to `spoke_account_ids` too, or the hub cannot assume the role.
4. **Image.** Build, then push to the `ecr_repository_url` output. Tags are immutable, so use a version, not `latest`.
5. **Kubeconfig.** Run the `kubeconfig_command` output as one of the admin principals.
6. **Fill in the placeholders** (list below), then create the Secrets out of band.
7. **Apply:** `kubectl apply -k deploy/k8s/overlays/eks-auto` (or `eks-auto-local`). The namespace is created by the
   base, so for local mode create `norn-central-users` after the namespace exists (apply once, or `kubectl create namespace
   norn-central` first).
8. **DNS** for the public host to the ALB the Ingress creates.
9. **First checks.** `kubectl -n norn-central rollout status deploy/norn-central`; both containers (one in local mode)
   Ready; open the public URL and sign in; run a read-only lookup; find the audit lines in the pod log; confirm that a
   user with no role (proxy-oidc) or a wrong password (local) is refused, with the same answer for a known and an unknown
   name.

### Every placeholder that must be filled in

| Where | Placeholder | Fill with |
|---|---|---|
| `deploy/terraform/terraform.tfvars` | admin principals, spoke accounts, org id, external id, optionally VPC ids | your values |
| `deploy/Dockerfile` | `@sha256:<digest>` comments on both `FROM` lines | pin the base image by digest |
| `deploy/k8s/overlays/eks-auto/kustomization.yaml` | `<account-id>`, `<region>`, tag `0.0.0` | the ECR URL from Terraform and your image tag |
| `deploy/k8s/overlays/eks-auto/ingressclass.yaml` | `arn:aws:acm:<region>:<account-id>:certificate/<certificate-id>` | an ACM certificate for the public host |
| `deploy/k8s/overlays/eks-auto/kustomization.yaml` | `10.60.0.0/16` (twice) | your VPC CIDR, if it is not the Terraform default |
| `deploy/k8s/base/deployment.yaml` | oauth2-proxy digest (all zeros); `AWS_REGION` | the real digest; your region |
| `deploy/k8s/base/configmap-central.yaml` | `public_url`, `<tenant-id>` (three places), `<client-id>` | your host and Entra ids (proxy-oidc) |
| `deploy/k8s/base/configmap-oauth2-proxy.yaml` and `deploy/oauth2-proxy.cfg` | `<tenant-id>`, `<client-id>`, `redirect_url` host | same values; keep both copies equal |
| `deploy/k8s/base/configmap-inventory.yaml` | the whole sample: devices, hosts, `base_account_id`, accounts, role ARNs | your real inventory; it must pass `inventory validate` |
| `deploy/k8s/base/networkpolicy.yaml` | `192.0.2.0/24`, `198.51.100.0/24`; the `ingress-nginx` namespace | your device networks; the controller namespace (ignored by the EKS overlays) |
| `deploy/k8s/base/ingress.yaml` | `norn.example.internal` (twice) | your host |
| `deploy/k8s/components/local-auth/configmap-central.yaml` | `public_url`, `trusted_proxies` | your host; the ALB's subnet CIDR (local mode) |
| Secret `norn-device-credentials` | `NORN_PANOS_API_KEY`, `NORN_CISCO_USERNAME`, `NORN_CISCO_PASSWORD`, `NORN_AWS_EXTERNAL_ID` | real values, created with `kubectl`, never committed |
| Secret `oauth2-proxy-secrets` | `oidc-client-secret`, `cookie-secret` | the Entra client secret; 32 random bytes, base64 (proxy-oidc) |
| Secret `norn-central-users` | `users.yaml` with scrypt hashes | made with `norn-central hash-password` (local) |
| Entra (proxy-oidc) | app registration, redirect `https://<host>/oauth2/callback`, roles `norn.viewer`, `norn.operator`, `norn.admin`, assignment required | see `deploy/README.md` step 3 |

Keep `public_url` the same in the ConfigMap, the Ingress host, the ACM certificate and (proxy-oidc) the Entra redirect
URI: Norn Central accepts only that host and origin (C4).

## 8. Known gaps and things to watch

- Nothing has been applied, built or run on AWS or Kubernetes (top of this guide).
- The `eks-auto` and `eks-auto-local` overlays assume the Terraform default VPC CIDR in three places. A different CIDR
  needs all of them changed.
- The sample inventory, device CIDRs, regions and account ids are examples. A deployment that keeps them will not reach
  real devices.
- The all-zeros oauth2-proxy digest will fail the image pull until replaced.
- `deploy/iam/hub-role.yaml` allows `NornReadOnly` in any account (narrowed by organization id only); the Terraform hub
  role lists the accounts. Prefer the Terraform one, or pass an organization id.
- The Terraform README lists "5. Create the Entra and oauth2-proxy secrets", which applies only to proxy-oidc.
- SAML sign-in is a plan ([central-saml-plan.md](../central-saml-plan.md)), not built, and not in `deploy/`.
