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

## Name and password (proof of concept)

Norn Central checks passwords itself (`auth.mode: local`, spec section 16); there is no oauth2-proxy sidecar and no
Entra app. Entra sign-in comes later by SAML. Steps 1 and 2 above (cluster, image) still apply.

1. **Make a hash per user.** `norn-central hash-password` prompts twice without echo (at least 12 characters) and
   prints one `scrypt$...` line. Never pass a password as an argument.
2. **Write `users.yaml`** (keep it out of git):

   ```yaml
   users:
     - name: alice            # [a-z][a-z0-9._-]{1,63}, unique
       display: Alice Example # optional
       role: admin            # viewer | operator | admin; at least one admin
       password: "scrypt$32768$8$1$<salt b64>$<hash b64>"
   ```

3. **Create the Secret out of band** (`deploy/k8s/base/secret-users-example.yaml` is placeholders only and is not in
   any kustomization):
   `kubectl -n norn-central create secret generic norn-central-users --from-file=users.yaml`
   Create the namespace first if it does not exist yet, and create `norn-device-credentials` yourself as in step 4.
   Edits to the Secret take effect without a restart (the file is re-read within about a minute).
4. **Apply the overlay.** Set the image and certificate as for `eks-auto`, then
   `kubectl apply -k deploy/k8s/overlays/eks-auto-local`
   The `trusted_proxies` value (`10.60.0.0/16`, the Terraform VPC default) is in
   `deploy/k8s/components/local-auth/configmap-central.yaml`; change it, and the NetworkPolicy CIDR in the `eks-auto`
   overlay, if your VPC differs.
5. **Check.** One container Ready; `https://<public_url>` shows the sign-in page; a wrong password gets the same
   answer for known and unknown names; `login_ok` and `login_failed` appear in the pod log.

Check offline with `kubectl kustomize deploy/k8s/overlays/eks-auto-local`.
