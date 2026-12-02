# Execution-Verified AI PR Reviewer

Reference AI code reviewer backed by `pumice-hub` isolated KVM microVMs. Instead of posting unverified static LLM guesses onto pull requests, every candidate bug hypothesis is tested against the PR checkout inside a leased sandbox and rolled back in `<1 ms` between candidates:

1. **Propose**: Either read candidate hypotheses from `--hypotheses-file` (deterministic CI/offline testing) or call an OpenAI-compatible `/chat/completions` endpoint against the PR diff.
2. **Isolate & Sync**: Acquire a keyless GitHub OIDC (`id-token: write`) or static bearer lease on `tier=untrusted-pr` with optional read-only `CacheKey`, and push workspace files via `pumice-cas` or tar over `/v1/fleet/leases/{id}/proxy/*`.
3. **Verify & Rollback**: Upload each hypothesis's PoC files, execute `verify_command`, classify as `verified` vs `false_positive`, run `merge_guard` over any `suggested_patch`, and call `POST .../rollback` (or cleanly reset the workspace when running on a cold/persistent-disk fallback returning HTTP `412`).
4. **Report**: Publish ONLY verified findings and telemetry metrics via an idempotent PR comment (`<!-- pumice-verified-ai-review -->`). Unreproduced guesses stay silent.

## Quick Start

### 1. Deterministic Dogfood Run (Local / Mock or Real Hub)

```bash
PUMICE_HUB_TOKEN=pm_hub_... \
node examples/verified_pr_reviewer/src/index.mjs \
  --hub-url https://hub.example.internal \
  --hypotheses-file examples/verified_pr_reviewer/fixtures/dogfood_hypotheses.json \
  --report-json build/review.json \
  --report-md build/review.md
```

### 2. Live LLM + Keyless GitHub OIDC

```bash
LLM_API_KEY=... \
node examples/verified_pr_reviewer/src/index.mjs \
  --hub-url https://hub.example.internal \
  --tier untrusted-pr \
  --oci-image-digest sha256:... \
  --cache-key cargo-main \
  --llm-base-url https://api.openai.com/v1 \
  --llm-model gpt-4.1-mini \
  --post-pr-comment
```

## Security Properties

- **Zero static fleet credentials on PRs**: Authenticates with `ACTIONS_ID_TOKEN_REQUEST_URL` / `ACTIONS_ID_TOKEN_REQUEST_TOKEN` mapped on `pumice-hub`.
- **Safe PoC path validation**: Rejects absolute paths, `..`, backslashes, and `.git` targets before uploading `poc_files`.
- **`merge_guard` enforcement**: Suggested patches touching `.git/`, `.github/workflows/`, `.cargo/config*`, `.env*`, or shell rc files are flagged and redacted unless `--allow-high-risk-patch` is passed.

## Tests

Zero external npm dependencies (`Node.js >= 20`):

```bash
node --test examples/verified_pr_reviewer/test/*.test.mjs
```
