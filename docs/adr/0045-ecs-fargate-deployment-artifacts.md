# 0045 — ECS on Fargate deployment artifacts

## Context

`AWS_MARKETPLACE_READINESS.md` §3.1 named "no ECS/EKS/Fargate deployment artefacts"
as an open gap — Marketplace requires paid container products to be deployable on
at least one of the three. §3.2 separately named secrets sourced from environment
variables rather than IAM as a distinct gap. This ADR covers both, because the
natural ECS artifact for secrets turns out to close the second gap too, at no cost
to either.

## Decision 1 — Fargate, not EC2-backed ECS, not EKS

ECS itself is not serverless; it is the orchestrator, and it has two launch types —
EC2 (the operator manages and patches the underlying instances) and Fargate (AWS
manages the compute; the task definition is the whole interface). This product is a
single stateless-at-the-process-level container serving HTTP — there is no cluster
topology, no multi-service mesh, and no operator benefit from EC2's extra control
here. Fargate removes an entire category of operational surface (AMI patching,
capacity planning, instance-level security) for a shape that does not need it. EKS
was not pursued for the same reason in the opposite direction: it is the right
choice for an organisation already standardised on Kubernetes, and a strictly larger
artifact surface (manifests, an ingress controller, cluster add-ons) for this
product's actual shape.

## Decision 2 — secrets flow through ECS's own `secrets` field, not application code

The task definition's `secrets` block references five Secrets Manager ARNs by name
(`PRIVACY_ENGINE_API_KEY__RUNNER`, `_AUDITOR`, and the three shipped packs' HMAC
keys). ECS's own agent — using the **execution role**, not the task role, and not
any credential inside the container — fetches each value at container start and
presents it to the process as a plain environment variable. `config/keys.py` and
`api/auth.py` read exactly that environment variable today; **no application code
changes at all**. This is the standard AWS pattern for exactly this situation, and it
resolves both open gaps from one artifact: Marketplace's "must use IAM roles... must
not request AWS credentials" (the container itself never touches AWS credentials —
ECS's control plane does the fetch before the container's entrypoint even runs) and
"deployable on ECS/Fargate" simultaneously.

## Decision 3 — the task role exists, and stays empty

AWS best practice separates the **execution role** (what ECS needs to start the
task — pull the image, write logs, fetch secrets) from the **task role** (what the
running application itself may call AWS with). Reusing one role for both would work
today, since the application makes zero AWS API calls at runtime, but it would silently
grant the *running process* the execution role's own permissions (image pull, secret
read) the moment anyone widened either role later — a privilege-separation mistake
waiting to happen, not a correctness bug today. The task role is created with only the
trust policy and no attached permissions, so it exists as the place a future
AWS-calling feature would get scoped permissions, without granting anything now.

## Decision 4 — the container health check uses `python3`, not `curl`

Confirmed directly (`docker run --entrypoint sh ... which curl wget`): the runtime
image has neither — `curl` exists only in the `builder` stage, deliberately excluded
from the lean `runtime` target (`docs/adr/0035` Decision 1). `python3` is always
present (it is the interpreter running the application). The health check command
(`python3 -c "import urllib.request,sys; sys.exit(0 if ...urlopen('http://localhost:8000/health',timeout=3).status==200 else 1)"`)
was run directly inside a real running container via `docker exec` and confirmed exit
code `0` — not assumed correct from reading the Dockerfile.

## Decision 5 — ephemeral task storage is the shipped default; EFS is documented, not built

Fargate's default task storage is exactly as durable as the `docker run` path's own
container writable layer — the same limitation `docs/adr/0033` already states for a
process restart, extended here to a task replacement. Building EFS support (a
filesystem, access points, security group rules, and — for the dashboard specifically
— a second task definition that mounts the same filesystem the API-writing task uses)
is real infrastructure this first artifact deliberately excludes, documented as the
explicit next step rather than half-built. `deploy/ecs/README.md` states this
plainly rather than leaving an operator to discover mid-deployment that job state
disappears on task replacement.

## Decision 6 — the dashboard is not included in this pass

The dashboard reads the same manifests and audit log an API-triggered run writes
(`docs/adr/0042`). In an ECS/Fargate deployment, "the same filesystem" requires the
EFS work Decision 5 defers — shipping a dashboard task definition without it would
produce a dashboard that always shows an empty run history, which is worse than not
shipping it at all. Add it once Decision 5's storage question is settled.

## Consequences

- New `deploy/ecs/` directory: `task-definition.api.json`, `iam-trust-policy.json`,
  `iam-execution-role-policy.json`, `README.md`.
- No source file under `src/privacy_engine/` changes — every secret and config value
  the task definition references already exists as a documented environment variable.
- `runtimePlatform.cpuArchitecture` defaults to `ARM64` (Graviton pricing); the
  README states the paired `docker build --platform` flag to change if targeting
  `X86_64` instead — both must move together or the task fails to start on an
  architecture mismatch.
- **Verified:** every JSON file is valid; the exact health-check command returns exit
  `0` against a real running container. **Not verified:** an actual `aws ecs
  create-service` deployment — no AWS account access exists in this environment. The
  first real deployment against these artifacts is the remaining confirmation, stated
  plainly in `deploy/ecs/README.md`'s own status line rather than implied as done.

## Alternatives considered

- **EC2-backed ECS.** Rejected per Decision 1 — no operational benefit for a single
  stateless container, and it reintroduces exactly the instance-management burden
  Fargate exists to remove.
- **EKS.** Rejected per Decision 1 — a strictly larger artifact surface for the same
  workload shape, appropriate only for an organisation already on Kubernetes.
- **Baking secrets into the task definition as plaintext `environment` entries.**
  Rejected outright — collides directly with Marketplace's "must not contain any
  hardcoded secrets" and CLAUDE.md §1 rule 3.
- **A single shared IAM role for both execution and task duties.** Rejected per
  Decision 3 — works today by coincidence (zero runtime AWS calls), and is exactly
  the kind of privilege-separation shortcut that becomes a real gap the moment either
  role's permissions grow.
