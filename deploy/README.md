# Deploying Norn Central

Run these from the repository root, in order. Nothing here is applied for you.

1. **Cluster.** Create the EKS cluster, ECR repository and hub role with `deploy/terraform/README.md`.
   For other accounts, deploy `deploy/iam/spoke-role.yaml` as a StackSet (parameters: hub role ARN, an external id).
   `deploy/iam/hub-role.yaml` is the CloudFormation alternative to the Terraform hub role.
2. **Image.** Build and push (tag it, do not use `latest`):
   `docker build -f deploy/Dockerfile -t <ecr-url>/norn-central:<tag> .` then `docker push`.
   Put the registry and tag in `deploy/k8s/overlays/eks-auto/kustomization.yaml`, and replace the
   `@sha256:<digest>` placeholders (Dockerfile, oauth2-proxy image) with real digests.
3. **Entra app registration** (single tenant). Redirect URI `https://<public_url>/oauth2/callback`. App roles
   `norn.viewer`, `norn.operator`, `norn.admin`. Enterprise application: Assignment required = yes, then assign
   groups to roles. Require MFA through Conditional Access. Use a client secret (or workload identity federation).
4. **Settings and secrets.** Edit the ConfigMaps in `deploy/k8s/base/` (tenant id, client id, host, inventory,
   ACM certificate ARN in the overlay). Create the real Secrets (`norn-device-credentials`, `oauth2-proxy-secrets`)
   yourself; `secret-example.yaml` holds placeholders only, so remove it from the kustomization once you have.
5. **Apply.** `kubectl apply -k deploy/k8s/overlays/eks-auto`
6. **First checks.**
   - `kubectl -n norn-central rollout status deploy/norn-central`
   - both containers Ready; `kubectl -n norn-central logs deploy/norn-central -c norn-central`
   - open `https://<public_url>`: you are sent to Entra, then land on Norn with your role
   - run a read-only lookup, and check the audit lines in the pod log (`NORN_AUDIT_STDOUT=1`)
   - a user with no app role must be refused

Check the manifests offline with `kubectl kustomize deploy/k8s/overlays/eks-auto`.
