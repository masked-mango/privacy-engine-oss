# Deploying to Amazon ECS on Fargate

Serverless — no EC2 instances to size, patch, or manage. AWS runs the container;
you define what it needs.

**Status: written to spec, not verified by an actual deployment.** This environment has
no AWS account access. Every setting below follows the application's real, documented
configuration surface (`api/settings.py`, `api/auth.py`, `config/keys.py`) and the
Dockerfile's actual `EXPOSE`/`CMD` — but the first real `aws ecs create-service` run
against these artifacts is the actual verification. Confirm `GET /health` and
`GET /ready` return `200` after your first deploy before trusting this further.

---

## What's here

- `task-definition.api.json` — the API service (`uvicorn`, port 8000).
- `iam-trust-policy.json` — the trust policy both IAM roles below need (lets ECS's
  own agent assume them on the task's behalf — this is what removes the need for any
  AWS access key inside the container at all).
- `iam-execution-role-policy.json` — permissions the **execution role** needs: pull
  the image from ECR, write logs, and fetch the five secrets referenced in the task
  definition's `secrets` block from Secrets Manager. No secret is ever pasted into the task definition or
  baked into the image; ECS's own agent fetches it via this role and hands the
  container a plain environment variable, so `config/keys.py`'s existing
  env-var-resolution code needs no change at all.

**The task role is deliberately not included as a policy file.** Create it with just
`iam-trust-policy.json` and no additional permissions — the engine does not call any
AWS API at runtime today (it never has), so the task role's job here is presence, not
privilege. Never reuse the execution role as the task role; they answer different
questions ("can ECS start this container" vs. "what can the running application do").

---

## Prerequisites

1. **An ECR repository** holding the image this Dockerfile builds:
   ```bash
   aws ecr create-repository --repository-name privacy-engine
   docker build --target runtime -t privacy-engine .
   docker tag privacy-engine:latest <ACCOUNT_ID>.dkr.ecr.<REGION>.amazonaws.com/privacy-engine:latest
   aws ecr get-login-password --region <REGION> | docker login --username AWS --password-stdin <ACCOUNT_ID>.dkr.ecr.<REGION>.amazonaws.com
   docker push <ACCOUNT_ID>.dkr.ecr.<REGION>.amazonaws.com/privacy-engine:latest
   ```
   `runtimePlatform.cpuArchitecture` in the task definition is set to `ARM64` — build
   for the architecture you actually push (Graviton/`arm64` is typically cheaper on
   Fargate; set both the `docker build --platform` flag and this field to `X86_64`
   together if you target Intel instead).

2. **Five secrets in AWS Secrets Manager** — real values, generated once, never
   reused across environments:
   ```bash
   aws secretsmanager create-secret --name privacy-engine/api-key-runner --secret-string "$(openssl rand -hex 32)"
   aws secretsmanager create-secret --name privacy-engine/api-key-auditor --secret-string "$(openssl rand -hex 32)"
   aws secretsmanager create-secret --name privacy-engine/hmac-key-insurance --secret-string "$(openssl rand -hex 32)"
   aws secretsmanager create-secret --name privacy-engine/hmac-key-hr --secret-string "$(openssl rand -hex 32)"
   aws secretsmanager create-secret --name privacy-engine/hmac-key-healthcare --secret-string "$(openssl rand -hex 32)"
   ```
   Each HMAC key must be at least 16 bytes (`config/keys.py`'s `MIN_KEY_BYTES`) —
   32 random hex bytes clears that with margin. **Losing an HMAC key changes every
   future pseudonymisation token for that pack** — back these up the way you would
   any signing key, not the way you'd back up an API key you can freely rotate.

3. **IAM roles:**
   ```bash
   aws iam create-role --role-name privacy-engine-ecs-execution-role \
     --assume-role-policy-document file://iam-trust-policy.json
   aws iam put-role-policy --role-name privacy-engine-ecs-execution-role \
     --policy-name privacy-engine-execution --policy-document file://iam-execution-role-policy.json

   aws iam create-role --role-name privacy-engine-ecs-task-role \
     --assume-role-policy-document file://iam-trust-policy.json
   ```

4. **A CloudWatch log group** matching the task definition's `awslogs-group`:
   ```bash
   aws logs create-log-group --log-group-name /ecs/privacy-engine-api
   ```

5. **Replace every `<ACCOUNT_ID>`, `<REGION>`, and `<TAG>` placeholder** in
   `task-definition.api.json` and the two IAM policy files before registering
   anything — none of them are valid ARNs as committed.

---

## Register and run

```bash
aws ecs register-task-definition --cli-input-json file://task-definition.api.json

aws ecs create-cluster --cluster-name privacy-engine

aws ecs create-service \
  --cluster privacy-engine \
  --service-name privacy-engine-api \
  --task-definition privacy-engine-api \
  --desired-count 1 \
  --launch-type FARGATE \
  --network-configuration "awsvpcConfiguration={subnets=[<SUBNET_ID>],securityGroups=[<SECURITY_GROUP_ID>],assignPublicIp=ENABLED}"
```

`assignPublicIp=ENABLED` is the quickest path to a working first deployment; put this
behind an Application Load Balancer with a private subnet and `assignPublicIp=DISABLED`
for anything beyond a smoke test — the task definition itself does not care which,
only the service's network configuration does.

---

## What this does not solve yet

- **Job and audit state is ephemeral**, Fargate's default task storage — a task
  replacement loses in-flight job records and starts the audit log fresh, the same
  documented limitation the plain `docker run` path already has (`docs/adr/0033`).
  If you need job/audit state to survive a task replacement, mount an
  [EFS volume](https://docs.aws.amazon.com/AmazonECS/latest/developerguide/efs-volumes.html)
  at `/app/jobs` and `/app/audit` instead of relying on task storage — not included
  here because it adds real infrastructure (an EFS filesystem, access points, security
  group rules) this first artifact deliberately keeps out of scope.
- **The dashboard is not included.** It needs to read the *same* manifests and audit
  log the API-triggered runs write, which means it needs the same persistent volume
  the point above already flags as unsolved — a dashboard task definition without that
  shared storage would just show an empty run history. Add it once the EFS question
  above is settled, not before.
- **No Application Load Balancer, no TLS.** `assignPublicIp=ENABLED` above is for a
  reachability smoke test, not a production listener. Terminate TLS at an ALB in front
  of this service before it serves real traffic — nothing here does that yet.
- **`--reference-date` and `--force`-style CLI operations aren't reachable via ECS at
  all** — `detokenise`, `rotate-subject-key`, and `erase-subject` are deliberately
  CLI-only (`docs/adr/0034`) and need `aws ecs execute-command` or a separate
  operator workstation with the image, not a change to this task definition.
