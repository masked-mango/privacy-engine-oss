#!/usr/bin/env bash
# Image verification -- PHASE_6_PLAN.md section 6.3, docs/adr/0035.
#
# Four things this script proves, in order:
#   1. The container does not change behaviour -- the golden pipeline,
#      run INSIDE the built image, reproduces the host-produced golden
#      artefacts byte-for-byte (CLAUDE.md section 4's determinism
#      contract, extended across the packaging boundary).
#   2. The baked spaCy model matches what redaction_benchmarks.json was
#      computed against -- proven the same way (2) is: the HR golden
#      pack routes its `notes` column through redact_free_text, so the
#      golden-file test above only passes if Phase 4's
#      min_redaction_recall startup check resolved successfully first.
#   3. Domain packs, identifiers, and recognizers all resolve inside the
#      image -- the same golden run exercises three separate packs
#      (insurance, hr, healthcare).
#   4. Non-root actually works for the real filesystem paths the engine
#      writes to (tmp_path-backed test output, inside a container
#      running as the unprivileged `privacy` user) -- not just `whoami`.
#   5. The image's own shipped CMD actually starts and serves traffic --
#      added after a real first run (docs/adr/0035 section 0) found a
#      build-succeeds-but-container-cannot-start bug that every check
#      above happened to catch only INDIRECTLY, via the verify stage's
#      own `pip install` sharing the same broken-shebang failure mode as
#      the real `CMD`. Nothing above this point ever runs the image with
#      its default command -- every prior `docker run` overrides it
#      (`id -u`, `printenv`, an explicit `pytest` invocation). Relying on
#      a coincidence to catch a regression once is not a reason to keep
#      relying on it; this check runs the actual `CMD`, no override, and
#      confirms it serves a real request.
#
# Plus the static assertions section 6.3 names: no secret env var is
# pre-set inside a freshly-run container, the image runs as non-root,
# and the spaCy model version LABEL is present.
#
# Run from the repo root: ./scripts/verify_docker_image.sh
# Exits non-zero on the first failed check, with which check failed.

set -euo pipefail

IMAGE_TAG="privacy-engine:verify-$(date +%s)"
SECRET_ENV_VAR_NAMES=(
  "PRIVACY_ENGINE_HMAC_KEY__INSURANCE"
  "PRIVACY_ENGINE_HMAC_KEY__HR"
  "PRIVACY_ENGINE_HMAC_KEY__HEALTHCARE"
  "PRIVACY_ENGINE_API_KEY__RUNNER"
  "PRIVACY_ENGINE_API_KEY__AUDITOR"
  "PRIVACY_ENGINE_VAULT_TOKEN"
)

echo "==> Building runtime target"
docker build --target runtime -t "${IMAGE_TAG}-runtime" .

echo "==> Static assertion: runs as non-root"
UID_INSIDE="$(docker run --rm "${IMAGE_TAG}-runtime" id -u)"
if [ "${UID_INSIDE}" = "0" ]; then
  echo "FAIL: container runs as uid 0 (root)"
  exit 1
fi
echo "OK: container runs as uid ${UID_INSIDE}"

echo "==> Static assertion: spaCy model version LABEL present"
MODEL_LABEL="$(docker inspect --format '{{ index .Config.Labels "privacy_engine.spacy_model" }}' "${IMAGE_TAG}-runtime")"
if [ -z "${MODEL_LABEL}" ]; then
  echo "FAIL: privacy_engine.spacy_model label missing"
  exit 1
fi
echo "OK: privacy_engine.spacy_model=${MODEL_LABEL}"

echo "==> Static assertion: no secret env var pre-set in a fresh container"
for VAR_NAME in "${SECRET_ENV_VAR_NAMES[@]}"; do
  VALUE="$(docker run --rm "${IMAGE_TAG}-runtime" printenv "${VAR_NAME}" 2>/dev/null || true)"
  if [ -n "${VALUE}" ]; then
    echo "FAIL: ${VAR_NAME} is pre-set inside the image -- a secret must never be baked in"
    exit 1
  fi
done
echo "OK: none of ${#SECRET_ENV_VAR_NAMES[@]} known secret env vars are pre-set"

echo "==> Building verify target (adds pytest + tests/, never pushed)"
docker build --target verify -t "${IMAGE_TAG}-verify" .

echo "==> Running the golden pipeline INSIDE the built image"
docker run --rm "${IMAGE_TAG}-verify" \
  pytest -q tests/golden/test_golden_run.py tests/golden/test_golden_classification.py

echo "==> Starting the runtime image with its real, unmodified CMD"
SMOKE_CONTAINER="privacy-engine-verify-smoke-$(date +%s)"
docker run -d --name "${SMOKE_CONTAINER}" \
  -e PRIVACY_ENGINE_API_KEY__RUNNER="verify-runner-key-not-a-secret" \
  -e PRIVACY_ENGINE_API_KEY__AUDITOR="verify-auditor-key-not-a-secret" \
  -e PRIVACY_ENGINE_API_JOBS_ROOT="/app/jobs" \
  -e PRIVACY_ENGINE_API_AUDIT_LOG_PATH="/app/audit/audit.jsonl" \
  -e PRIVACY_ENGINE_HMAC_KEY__INSURANCE="verify-key-not-a-secret-and-long-enough" \
  -e PRIVACY_ENGINE_HMAC_KEY__HR="verify-key-not-a-secret-and-long-enough" \
  -e PRIVACY_ENGINE_HMAC_KEY__HEALTHCARE="verify-key-not-a-secret-and-long-enough" \
  -P "${IMAGE_TAG}-runtime" >/dev/null
cleanup_smoke_container() {
  docker rm -f "${SMOKE_CONTAINER}" >/dev/null 2>&1 || true
}
trap cleanup_smoke_container EXIT

HOST_PORT="$(docker port "${SMOKE_CONTAINER}" 8000/tcp | head -1 | cut -d: -f2)"
READY=""
for _ in $(seq 1 30); do
  if curl -sf "http://localhost:${HOST_PORT}/health" >/dev/null 2>&1; then
    READY="1"
    break
  fi
  sleep 1
done
if [ -z "${READY}" ]; then
  echo "FAIL: the shipped CMD did not start a container serving /health within 30s"
  echo "----- container logs -----"
  docker logs "${SMOKE_CONTAINER}" || true
  exit 1
fi

HEALTH_BODY="$(curl -sf "http://localhost:${HOST_PORT}/health")"
if [ "${HEALTH_BODY}" != '{"status":"ok"}' ]; then
  echo "FAIL: /health returned unexpected body: ${HEALTH_BODY}"
  exit 1
fi
echo "OK: shipped CMD serves GET /health -> ${HEALTH_BODY}"

READY_BODY="$(curl -sf "http://localhost:${HOST_PORT}/ready")"
if [ "${READY_BODY}" != '{"status":"ready","reasons":[]}' ]; then
  echo "FAIL: /ready returned unexpected body (all three baked packs must resolve): ${READY_BODY}"
  exit 1
fi
echo "OK: shipped CMD serves GET /ready -> ${READY_BODY} (all baked domain packs resolved)"

cleanup_smoke_container
trap - EXIT

echo "==> All image verification checks passed"
