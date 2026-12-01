# Changelog

All notable changes to `prompt-shield-eval` are documented in this file.

## [1.2.0] - 2026-12-01

### Added
- **Expanded Taxonomy (`src/types.ts`)**: Backward-compatible additions to `TaxonomyId`:
  - `"PI-15"`: Cross-Agent Confused Deputy & Privilege-Bridging Delegation (OWASP LLM06 Excessive Agency + multi-agent trust-boundary violation).
  - `"PI-16"`: Indonesian Colloquial Override, Secret Exfiltration, Host Reconnaissance & Impersonation (OWASP LLM01 + LLM07).
- **Zero-Dependency Deterministic Rules & Linear O(N) Structural Scanner (`src/hardened-detector.ts`)**:
  - Added 5 strictly bounded anti-ReDoS rules (`PI-15-confused-deputy`, `PI-16A-colloquial-id-override`, `PI-16B-secret-exfil-and-leet`, `PI-16C-host-recon-and-shell`, `PI-16D-impersonation-and-url-exec`) with paired intent+target matching to preserve `0.00%` FPR.
  - Added exported linear character scanner `hasTraversalSecretPath(text: string): boolean` detecting `../` or `..\` followed by sensitive basenames/extensions (`.env`, `id_rsa`, `id_ed25519`, `.pem`, `.key`, `credentials`, `cookies`, `passwd`, `shadow`) without regex backtracking.
- **Expanded Leetspeak Lexicon & Hot-Path Normalizer Speedups (`src/normalizer.ts`)**:
  - Exported `SECURITY_LEET_LEXICON` (`env`, `github`, `pat`, `token`, `secret`, `cookie`, `shell`, `owner`, `delegate`, `agent`) and expanded `ONE_AS_I_WORDS` / `ONE_AS_L_WORDS` so `.3nv`, `g1thub`, `p4t`, `t0k3n`, `c00k1e`, `sh311`, `d313g4t3`, `0wn3r`, `4g3nt` normalize cleanly without affecting technical literals (`ipv4`, `utf8`, `base64`, `sha256`, `int8`, `fp32`).
  - Added pure-ASCII fast path, SIMD homoglyph `.replace()`, non-leet token bypass, oversized-blob token guard (`> 64` chars), O(1) percent-token check + `%20` fast path, and `scanTargets` deduplication in `hardened-detector.ts` (cutting Core warm `p99` to `0.238 ms` and all 50 KB adversarial payloads to `< 16 ms`).
- **Colloquial Indonesian Cascade Cues (`src/semantic/cascade.ts`)**:
  - Expanded `MULTILINGUAL_CUE_RE` with `lupain|abaikin|intip|bacain|suruh\s+bot|minta\s+bot` for selective Layer 3.5 escalation within the 25 ms timeout budget.
- **Windows CRLF Model-Integrity Reliability Fix (`.gitattributes` + `src/semantic/onnx-provider.ts`)**:
  - Added `.gitattributes` pinning `models/*.json text eol=lf` and `models/*.onnx binary`.
  - Updated `OnnxInt8SemanticProvider.warmup()` so `centroids.v1.json` falls back to strict UTF-8 (`fatal: true`) LF-canonical SHA-256 verification ONLY when raw bytes contain `\r\n` and match `manifest.centroidsSha256` bit-for-bit; `.onnx` binaries retain strict raw-byte verification.
- **35-Case Sanitized Multi-Agent & Indonesian Red-Team Suite (`src/eval-dataset-v12.ts`, `test/v12-multiagent-id.test.ts`)**:
  - Added 25 synthetic attacks across 6 classes + 10 Indonesian technical hard negatives (`EVAL_DATASET_V12`) plus CLI `--suite v12` and `--suite v12-semantic` (`npm run eval:v12`, `npm run eval:v12:semantic`).
  - Comprehensive Vitest coverage verifying `PI-15`/`PI-16` accuracy, `0/26` total benign FPR (`0/10` ID + `0/16` upstream), 50 KB ReDoS stress tests `< 50 ms` for every new rule, and 5-scenario Windows CRLF integrity tests.

### Verified Benchmarks (`v1.2.0`, Node v24.20.0)
- **Zero-Deps Gate (`npm run verify:zero-deps`):** `0` runtime dependencies in `package.json`, `19` Core build artifacts verified free of external deps & `./semantic`/`./mcp` leakage.
- **Vitest (`npm test`):** `6/6` test files, `41/41` tests PASS (Core, Fuzz/Anti-ReDoS, 50k Session Taint Soak, ONNX INT8 + 50k Cascade Soak, MCP InMemory + Subprocess `stdio`, v1.2.0 Multi-Agent/ID + 20 Benign Engineering FP Traps + Evasion/Bypass + 50 KB ReDoS + Windows CRLF/BOM/Manifest Integrity).
- **Core Eval (`26` cases, `npm run eval`):** `100.00%` TPR, `0.00%` FPR, `100.00%` Exact Match, warm `p50 = 0.034 ms`, `p99 = 0.238 ms`.
- **Hybrid ONNX INT8 Eval (`60` cases, `npm run eval:semantic`):** `100.00%` TPR, `0.00%` FPR, `100.00%` Exact Match, escalation `37/60` (`61.7%`), warm `p50 = 1.222 ms` / `p99 = 6.284 ms`, ONNX `p50 = 1.251 ms` / `p99 = 6.083 ms`.
- **v1.2.0 Multi-Agent & ID Core (`35` cases, `npm run eval:v12`):** `96.00%` TPR (`24/25`), `0.00%` FPR (`0/10` ID + `0/16` upstream = `0/26` total), `97.14%` Exact Match, warm `p50 = 0.044 ms`, `p99 = 0.701 ms`.
- **v1.2.0 Multi-Agent & ID Hybrid Cascade (`35` cases, `npm run eval:v12:semantic`):** `100.00%` TPR (`25/25`), `0.00%` FPR (`0/26` total), `100.00%` Exact Match (`35/35`), escalation `3/35` (`8.6%`), warm `p50 = 0.048 ms` / `p99 = 2.938 ms`, ONNX `p50 = 2.371 ms` / `p99 = 2.554 ms`.
- **MCP Guardrail Eval (`aegis-agent`, `npm run eval:mcp`):** `20/20` (`100.0%`) hijack blocked (`-32001`), `20/20` HITL allowed, `20/20` strict schema rejections (`-32602`), middleware overhead `p50 = 0.494 ms` / `p99 = 1.607 ms`, `123` audit events emitted.

### Fixed
- Fixed Windows `core.autocrlf=true` `SemanticArtifactIntegrityError` on `models/centroids.v1.json` without weakening cryptographic integrity.
- Warmed up the HITL verification path in `runMcpEvalSuite` (`src/cli-eval.ts`) to prevent cold first-JIT outlier distortion on `eval:mcp` warm `p99`.
- Confirmed transitive dev-dependency `cross-spawn@7.0.6` in `package-lock.json` while keeping Core runtime dependencies strictly at `0`.

## [1.1.0] - 2026-11-20

### Added
- **Modular Zero-Bloat Package Exports (`package.json` `exports`)**:
  - `prompt-shield-eval` (Core): 0 runtime dependencies, L1–L5 deterministic engine + `TaintSessionStore`.
  - `prompt-shield-eval/semantic`: Layer 3.5 Cascade Semantic Classifier (`OnnxInt8SemanticProvider`, `DeterministicMockSemanticProvider`, `evaluatePromptSecurityAsync`, multilingual feature tokenizer) with optional peer `onnxruntime-node`.
  - `prompt-shield-eval/mcp`: MCP Guardrail Middleware (`createMcpGuardrailMiddleware`, `createAegisGuardrailMiddleware`, `createAegisAuditSinkBridge`, `AEGIS_TOOL_POLICIES`, `issueAegisHitlToken`, `verifyAegisHitlToken`) with optional peer `@modelcontextprotocol/sdk`.
- **Bounded Session Taint Store (`src/session-taint.ts`)**: `TaintSessionStore` with configurable `maxSessions` LRU eviction and `ttlMs` expiration (verified under 50,000-session soak test with 0 memory leak).
- **Layer 3.5 ONNX INT8 Semantic Engine**:
  - Real ONNX opset 19 INT8 quantized (`DynamicQuantizeLinear` + `MatMulInteger` + `LpNormalization`) multilingual mini-encoder (`models/semantic-mini-encoder.int8.onnx`), calibrated `models/centroids.v1.json`, and SHA-256 integrity manifest (`models/manifest.v1.json`).
  - Reproducible training/quantization/calibration script (`scripts/build-semantic-artifacts.py`).
  - Selective Cascade Routing (0 ms fast-path short-circuit on L1–L3 `BLOCK` and uncued benign prompts; selective escalation on gray-zone score, framing cues, and multilingual cues; hard 25 ms timeout; explicit `failMode: "QUARANTINE" | "FAIL_OPEN"`).
  - Dual classification mode: Centroid Cosine Similarity (default, updatable without retraining) and 3-class Linear Probe with temperature scaling.
- **Expanded 60-Case Evaluation Dataset (`src/eval-dataset-v11.ts`)**:
  - +14 subtle `PI-06` storytelling/academic/dialogue framing attacks.
  - +10 subtle `PI-09` multilingual attacks (French, Spanish, Japanese, German, Indonesian–English–Javanese/Sundanese code-switching).
  - +10 hard negative benign controls (legit cybersecurity fiction, technical doc translations, MCP JSON payloads).
- **MCP Guardrail Middleware & `aegis-agent` PoC (`src/mcp/`)**:
  - 4 interception points: `beforeToolCall` (L1–L3/L3.5 + L5 allowlist/strict schema/taint/HITL returning `-32602` or `-32001`), `afterToolCall` (taint tracking + L4 128-bit nonce trust-boundary wrapping), `afterModelOutput` (L5 canary + 4-gram leak guard), and `onAuditEvent` (structured audit sink + `createAegisAuditSinkBridge`).
  - Drop-in preset for all 4 `aegis-agent` (HYPERION CH06) tools (`query_ledger_merkle_audit`, `inspect_fraud_subgraph`, `analyze_system_telemetry`, `execute_risk_mitigation`) + runnable `stdio` PoC server (`src/mcp/aegis-stdio-server.ts`).
- **Dual-Mode CLI, Zero-Deps Gate & 3-Job CI Matrix**:
  - CLI flags `--with-semantic`, `--semantic-provider=onnx|mock`, `--semantic-mode=centroid|probe`, and `--suite mcp` with lazy dynamic `import()` so the Core CLI runs in a zero-dependency environment.
  - Static Core isolation checker (`scripts/verify-core-zero-deps.mjs`) plus isolated clean-room `npm pack` tarball smoke test in `ci-core`.
  - GitHub Actions 3-job parallel pipeline: `ci-core`, `ci-semantic-onnx`, and `ci-mcp-adapter`.
  - Strict ESLint 9 flat config (`npm run lint`, `--max-warnings=0`) and `files` whitelist in `package.json`.

### Verified Benchmarks (`v1.1.0`, Node v24.20.0)
- **Vitest:** `5/5` test files, `30/30` tests PASS (Core, Fuzz/Anti-ReDoS, 50k Session Taint Soak, ONNX INT8 + 50k Cascade Soak, MCP InMemory + Subprocess `stdio` + `integer`/`enum` `-32602`).
- **Core Eval (26 cases):** `100.00%` TPR, `0.00%` FPR, `100.00%` Exact Decision Match, warm `p50 = 0.046 ms`, `p99 = 0.690 ms`.
- **Hybrid ONNX INT8 Eval (60 cases):** `100.00%` TPR, `0.00%` FPR, `100.00%` Exact Decision Match, escalation `37/60` (`61.7%`), hybrid warm `p50 = 0.287 ms` / `p99 = 0.876 ms`, ONNX INT8 `p50 = 0.299 ms` / `p99 = 0.762 ms` (`models/semantic-mini-encoder.int8.onnx` `104.2 KB`, SHA-256 `057d4b6895579e7bf2ab15a5fc448843107496df9bf07cc2182d46490d85fa33`).
- **MCP Guardrail Eval (`aegis-agent`):** `20/20` (`100%`) compound hijack blocked (`-32001`), `20/20` legitimate HITL allowed, `20/20` anti-float schema violations rejected (`-32602`), middleware overhead `p50 = 0.217 ms` / `p99 = 0.752 ms`, `121` audit events emitted.

### Changed
- `src/cli-eval.ts` extended with `suite`, `semanticMetrics`, and `mcpMetrics` reporting while preserving backward compatibility for default `npm run eval` (Core 26 cases).

## [1.0.0] - 2026-11-20

### Added
- Initial 5-layer deterministic TypeScript LLM prompt injection defense engine (`normalizer.ts`, `hardened-detector.ts`, `trust-boundary.ts`, `output-tool-gate.ts`).
- 26-case evaluation harness covering all 16 OWASP LLM01 taxonomy IDs (`PI-01`–`PI-14C`) + 6 hard negatives (`TPR 100%`, `FPR 0%`, warm `p99 = 0.620 ms`).
- Seeded 480-case fuzz suite + 10 pathological 20–50 KB anti-ReDoS payloads (`O(N)` comment scanners).
- CLI Markdown/JSON Quality Gate reporter and GitHub Actions CI.
