# S5 — Packaging, docs, demo preparation Implementation Plan


**Goal:** A Linux Docker image that reproduces the CLI, benchmark (quick) and demo; README and Chapter 3.1 material complete; the official benchmark results and figures committed.

**Spec:** `docs/design/2026-11-10-pqc-pdf-signing-design.md` (S5).

## Global Constraints

- Docker image builds liboqs 0.16.0 with exactly the flags of `scripts/build_liboqs.sh`; `uv sync --frozen --no-dev`; `UV_NO_SYNC=1` so `uv run` (used by `demo.sh`) never touches the network.
- Docker numbers are never committed as official results.
- Official results: one `pqc-pdf bench --profile full` run on the measurement machine with nothing else running, then `pqc-pdf plots`, committed under `results/<run-id>/`.

## Review Focus

1. **Image built on arm64 Mac vs x86 grader machine** → no architecture-specific flags in the Dockerfile (liboqs `OQS_DIST_BUILD=ON` is portable).
2. **`demo.sh` inside the container** → runs non-interactively with `--auto`, no `open`, no network.
3. **README instructions copy-pasted by a teammate on a fresh Mac** → every command verified in this session.

---

### Task 1: Docker image
- [ ] `Dockerfile` + `.dockerignore`; build; verify `algorithms` (16 OK), `bench --profile quick`, `demo.sh --auto` (three statuses) inside the container → commit `build: Docker image for reproducibility`.

### Task 2: Official results + docs
- [ ] Full benchmark run (idle machine) → `pqc-pdf plots` → review every figure → commit results.
- [ ] `docs/architecture.md` (module diagram, signing model, statuses, environment table filled from `env.json`), README sections for benchmark, results and Docker → commit `docs: architecture (Chapter 3.1), README, official results`.
