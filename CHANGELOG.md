# APRF Changelog

All notable changes to the AI Production Readiness Framework are documented here.
Format follows [Keep a Changelog](https://keepachangelog.com/). Versioning is SemVer
(`APRF_GOVERNANCE.version`). JSON Schema path versions (`spec-schema/0.7`,
`attestation-schema/0.6`) are independent — see `governance.schemaVersioning`.

## [Unreleased]

### Added
- CLI `aprf init-imports` writes empty `imports/<plugin>/README.md` stubs for measured packs. REPORT/assess show code-found vs measured PASS vs NOT_DEMONSTRATED counts (not a new gate).
- Build stamps git SHA into `BUILD.json` / `aprf version` (`@stackrail-io/aprf@0.1.7`).
- **Agent, harness, and evaluation production readiness** ([APRF-RFC-0015](rfcs/0015-agent-harness-eval-production-readiness.md), accepted): operational inventory + capability-graph schemas; new Checks `AGN-M5`, `TOL-M6`, `HUM-M5`, `EVL-M5`, `OBS-M3`, `REL-M9`; Agents lens adds those IDs plus `MEM-M2`, `MEM-M3`, `CTX-M2`, `MEM-R1`, `EVL-R1` (Core/Regulated lists unchanged); SignalDefs and composed `THR-*` agent scenarios; reference collectors and architectural invariant tests. No Agent profile; threats remain informative.
- **Threat composition from multi-kind signals** ([APRF-RFC-0014](rfcs/0014-threat-composition-from-signals.md)): `spec/aprf-signal-registry.yaml` (production-mechanism kinds + SignalDefs), `spec/aprf-threat-composition.yaml` (pilot `THR-shadow-agents`), deterministic `evaluateThreatComposition` in `@stackrail-io/aprf-engine`, assess `threatExposure` / `signalObservations`, REPORT suspected vs confirmed exposure. Checks remain the sole gate unit. CI: `aprf:signals`, `aprf:threats`.
- **Assessment target kinds + Framework profile** ([APRF-RFC-0013](rfcs/0013-assessment-target-kinds.md)): `systemType` (`ai-application` | `ai-framework` | `non-ai-platform` | `unknown`), orthogonal `applicationCapabilities`, official `aprf-profile-framework` (7 primitive Checks), and canonical `resolveAssessmentTarget()` in `@stackrail-io/aprf-framework-definition@0.12.0`. CLI: `--system-type` required for assess/audit/resolve-target (TTY interactive prompt when omitted; non-TTY needs the flag, `APRF_SYSTEM_TYPE`, or `--profile framework` — no silent Core default); `--capabilities`; `aprf resolve-target --json`; `assessmentKind=aprf-framework` + `scope.reportBanner` for claim honesty. `@stackrail-io/aprf@0.1.6` pins framework-definition `0.12.0`.

### Fixed
- Filesystem walk is BFS with a 20000-file default, skips i18n/locales/static/_next/out (not `examples/`), shares one file index per collect, and records `walkMeta` on `assessment.json` (informational; never gates). Truncation is true only when matching files remain after the cap.
- Empty domains score `null`, not 100.
- SEC2-M1 no longer FAILs on PEM headers without a key body, generic `api_key` assigns, Example-docstring samples, regex literals, or placeholder values. Commented-out high-confidence keys (`AKIA`/`sk-`/`ghp_`/`xox-`) still FAIL. A neighboring `example` word does not hide a real key.
- In-scope AI apps score missing harm-policy / disclosure / playbooks / journey-SLO / eval-suite-CI / distributed-trace linkage as NOT_DEMONSTRATED, not N/A.
- Control-evidence scans skip `docs/`, `examples/`, root README/CODE_OF_CONDUCT/CONTRIBUTING/CHANGELOG/SECURITY, and `.github` except `workflows/` (nested template READMEs still count; the walk still visits `examples/` for secrets).
- Remaining collectors through context-compaction apply that control-evidence skip (fixture smokes write under `policies/`). Scope/inventory scans still see `docs/` and `.github/actions` so they can override `present=false` N/A; PASS still needs evidence refs or an explicit import.
- Remaining collectors from context-sensitive-inclusion through platform-scaffolding apply that control-evidence skip (fixture smokes write under `policies/`).
- Remaining collectors from policy-as-code through workload-identity-runtimes apply that control-evidence skip (fixture smokes write under `policies/`). Scope/inventory scans still see `docs/` and `.github/actions` so they can override `present=false` N/A; PASS still needs evidence refs or an explicit import.
- AUTHZ collectors (policy-as-code, sensitive-doc-abac, high-priv-agent-review, agent-role-matrix) no longer PASS on docs-only / `.github/actions` inventory plus import metrics. `present=false` still overrides N/A from scope `found`; PASS requires control-evidence refs or `present=true`.
- Control-evidence skip also covers `site/blog`, plugin `SKILL.md`, nested README/AGENTS/CHANGELOG documentation filenames (not `agents.py` / `security.ts`; template READMEs still count), and `.github/workflows` for non-CI checks. CI collectors opt in to workflows. Agent-loop spawn/scope scans skip `examples/` but still see `.github/actions` and docs. Helm packaging trees are not eval suites; `tests/evals` (including `charts/`) is. Example-docstring secret samples are skipped past the first 800 characters; assigned triple-quoted strings (including `r"""` / `f"""` prefixes) are not treated as docstrings (parenthesized suite docstrings still skip). Weak generic `api_key`/PEM hits and `ObsidianVault` no longer PARTIAL SEC2-M1; generic `export`/`vector store` no longer PARTIAL PRI-M2/INF-M1; `moderateText.js` counts for SAF-M1. Policy-as-code and AI deploy-policy evidence scans still see `.github/workflows`. PRI-M2 path matching includes `Delete/Export AI logs`, `Delete/Export AI memory`, and `purge-chat-history`; JS `export const` / `export * from './ai-logs'` and isolated `"AI logs"` strings or generic tool logs are not AI deletion scope.
- Eval-CI, traces, agent-loop, and injection-policy matching ignore generic PR workflows, bare `openai`/`anthropic`/`mcp`, `has_permission`, and credential-injection tests. Missing eval/trace surfaces on in-scope AI apps are NOT_DEMONSTRATED.
- Control-evidence skip covers the whole `plugins/*/skills/**` tree (not only `SKILL.md`). Nested `pkg/evals/` SDK modules are not eval suites (`pkg/evals/test_accuracy.py`, `suite.yaml`, `golden_set.json`, `tests/evals`, repo-root `evals/`, and `harness/evaluation` still are). Injection-policy and agent-loop scope do not cite `.github/workflows` (`.github/actions` still in AGN-M2 scope). Commented helm `ExternalSecret` samples do not PARTIAL SEC2-M1; transient `chat_history` is not PRI-M2 (file-backed `json.loads`/`read_text`/`read_bytes` still is; a lone `Path()` is not); MCP protocol implementations are not AGN-M2 / SEC-M1 / SCI-M2 inventory; test-only injection files are not SEC-M1. Shared `readText` cache is keyed by file. Injection CI matches executable `run`/`script`/`before_script` bodies (plain/`>` folded scalars, `|` blocks, quoted folds), not `after_script`, `continue-on-error`, `allow_failure`, `env` values, or workflow metadata. Jenkinsfile `sh` payloads (including `sh('...')` and triple-quoted strings) are decoded; `|| true` and ignored `returnStatus: true` are not gates. YAML comments after closing quotes are stripped. Blank lines do not end `allow_failure`/`continue-on-error`/`env` scope; commented policy keys do not. Folded `>` paragraph breaks stay separate commands.
- HTTP auth probe no longer seeds builtin AI prefixes when no OpenAPI/FastAPI routes were found.
- First batch of collectors honor the CLI `--max-files` walk cap (no per-collector 4000/5000/8000 floors). Applicability/signal scans in that batch no longer clamp to 2000 files. N/A from a missing surface requires a complete walk (truncated scans stay not demonstrated).
- Remaining collectors honor the CLI `--max-files` walk cap (no per-collector 4000/5000/6000/8000 floors or 2000-file applicability clamps).
- Remaining collectors require a complete walk before N/A from a missing surface (truncated scans stay not demonstrated). AUTHZ-M1 does not fail privileged routes solely because denial tests fell beyond `--max-files`.
- RFC-0015 collectors: no synthetic `agent-N` inventory rows; exercise PASS requires listed `cases`/`results`/`samples` (numeric `caseCount` is not a pack); capability-graph confused-deputy only when an MCP hop is followed later by data/API; Agents-lens repo heuristics narrowed; inventory history records the current digest on every write.
- RFC-0015 follow-up: deny vs sample case semantics; fresh-file case counting; graph import shape checks; TOL-M6 no longer PASSes on graph-proven absence.
- Engine `evaluateRules({ runDetectors: true })` no longer AND-fails on `manual-attest` (attestation fallback is skipped when scoring real detectors), so hybrids can PASS.
- `selectApplicableRules` excludes `deprecated` Checks (aligned with CLI assess).
- Relabel **AGN-M1** from `automated` → `hybrid` (keeps `manual-attest` fallback; default evidence floor E3). Loader rejects `automated` + `manual-attest`.

### Changed
- **Breaking CLI:** `aprf audit` / `aprf assess` exit **2** when the mandatory gate FAILs. Pass `--no-fail-on-gate` for the previous exit 0. An explicitly supplied `--target` that does not exist exits 1 (omitted `--target` still defaults to the current directory). Non-TTY missing `--system-type` prints a one-line error (no stack).
- Catalog P1 tooling (build/CI hygiene): `build-catalog` runs full YAML lint/path checks; CI diffs `evidence-type-ids.ts` with `catalog.ts`; pruned unused detector allowlist entries; INF siblings `relatedRules` point at `SCI-R1` instead of deprecated `INF-R1`.
- N/A existence gates in `passCondition` for reliability, model-lifecycle, and agents Checks (synced into `aprf-spec.json`); polished gate wording (explicit subjects; PRM-M3/EVL/AGN-R1/PRM-R2 scope fixes); **CHG-M1** / `prompt-model-version-retention` evaluate prompts and model pins per in-scope type (pin inference excludes provider SDK names; explicit `inUse=false` → N/A).
- N/A existence gates in `passCondition` for data, governance, safety, security, cost, and cross-cutting Checks (synced into `aprf-spec.json`); polished gate wording (explicit subjects; DG-M2/PRI-M3/CMP-M3/CMP-R3/ORG-R3 scope fixes).
- Validate/build enforce YAML↔spec `method` and `passCondition` match.

## [Catalog 0.12.0] / [@stackrail-io/aprf@0.1.5] — 2026-08-14

MINOR catalog release: Evidence Assurance Tiers (APRF-RFC-0011), peer crosswalks, detector↔plugin bridge, and REPORT honesty fixes.

Release package versions:
- `@stackrail-io/aprf-engine@0.12.0`
- `@stackrail-io/aprf@0.1.5` (pins engine `0.12.0`, framework-definition `0.11.0`)

Framework package remains `@stackrail-io/aprf-framework-definition@0.11.0`. Spec `governance.version` stays **0.11.0**. [APRF-RFC-0011](rfcs/0011-evidence-assurance-tiers.md) status → **accepted**.

### Added
- **Evidence Assurance Tiers (E0–E5)** — [APRF-RFC-0011](rfcs/0011-evidence-assurance-tiers.md): Check `evidencePolicy.minimumTier` / `acceptableEvidence`, starter [`spec/evidence-types.yaml`](spec/evidence-types.yaml), assess `controls[].evidenceTier` (`achieved` / `minimum` / `verification`), REPORT shows Evidence / Required / UNVERIFIED. PASS requires `achievedTier >= minimumTier`; below-floor stays PARTIAL (not a sixth status). Defaults: manual→E1, hybrid→E3, automated→E4. Achieved tier is derived from graph classes + fresh measured imports (not `statusHint=pass`); `UNVERIFIED` means below floor only; `matched[]` is observed∩acceptable; plugins may declare `emitsEvidenceTier` (generated `plugin-evidence-tier-map.json`).
- Fine-grained informative peer crosswalks in `spec/aprf-spec.json`: **OWASP AISVS 1.0** (`aisvs:v1.0-C*.*`), **ASVS 5.0** (80), **OpenCRE** (13 CWE bridges), **CSA MAESTRO** (7 layers + 5 extended threats), **FIASSE/SSEM** (61); OWASP LLM Top 10 controls gain `relatedPeerControlIds` AISVS bridges ([APRF-RFC-0010](rfcs/0010-peer-crosswalks-aisvs-asvs-opencre-maestro-fiasse.md)).
- `scripts/draft-peer-crosswalk-controls.mjs` — draft/apply peer `controls[]` + LLM→AISVS bridges from a local OWASP AISVS 1.0 checkout (`--aisvs-root`) and compact ASVS/OpenCRE/FIASSE inventories under `scripts/peer-crosswalk-inventories/`.
- Detector↔plugin bridge: complete `plugin.detectorIds` for orphan Check detectors; generate `detector-plugin-map.json`; `aprf:detector-bridge` in local `validate` and `.github/workflows/ci.yml` (every Check detector except `manual-attest` must be claimed; join maps must match plugin YAML).
- Real hybrid collectors for former import-only stubs: `langsmith`, `phoenix`, `wandb`, `helicone`, `prometheus`, `grafana`, `cloudwatch` (repo config/IaC scan + `imports/<id>/`); shared factory `collectors/lib/repo-import-collector.ts`.

### Changed
- Wave-1 `evidencePolicy` on **SEC-M1**, **SEC-M4**, **INF-M1**–**INF-M4**, **INF-R3** (minimumTier E3 + acceptableEvidence type IDs).
- Wave-2 `evidencePolicy` on **AUTHN-***, **AUTHZ-***, **SEC2-***, **SCI-*** (minimumTier E3 + acceptableEvidence); primary plugins declare `emitsEvidenceTier`.
- Wave-1 collectors emit report `evidenceTypes[]` (provenance for `matched[]`); `CLASS_TO_EVIDENCE_TYPES` narrowed so broad `iac`/`policy` classes no longer invent unrelated type IDs.
- Starter evidence registry adds `cloud_configuration` (E3, non-IaC live/exported cloud config) and operational log types `application_logs`, `infrastructure_logs`, `cloud_audit_logs`, `network_flow_logs` (E4); wired into wave-1 Check `acceptableEvidence` where applicable (INF-R3 stays IaC-gated).
- Catalog build validates `relatedPeerControlIds` and refuses peer controls with no `mappings[]` row; assessment/HTML surface related-peer refs; `REPORT.html` groups Framework crosswalk lists by framework.
- Peer-map quality: ASVS 5.0 chapter affinities (not ASVS 4), AISVS sourced from official OWASP AISVS 1.0 (C10=MCP / C11=Adversarial Robustness), LLM→AISVS bridges remapped to v1.0 sections (LLM10 consumption seed limited to C9.1), ASVS/FIASSE prefer Check IDs over pillar expansion.
- Docs sync: README / ARCHITECTURE / CONTRIBUTING and package READMEs now describe the shipped CLI assessment path, threat-map + crosswalks (informative), and corrected Regulated profile count (51).
- CI / `npm run validate` run `aprf:check-spec-sync` (`aprf:sync-rfcs` + `aprf:sync-stats` + `aprf:sync-evidence-tiers`, fail on `spec/aprf-spec.json` drift) alongside `aprf:threat-map`.
- REPORT separates **UNVERIFIED (below floor)** from **metrics-incomplete PARTIAL** (repo signals without measured proof); only `evidenceTier.verification === UNVERIFIED` is labeled UNVERIFIED; table filter drops redundant Partial chip (keep Needs verification).
- Promoted **INF-R3** from manual to **hybrid** with collector `ai-iac-cis-policy` (production-AI IaC + CIS-aligned policy checks on apply/PR; inventory-gated PASS; measuredAt ≤90d; N/A via `productionAiInfrastructurePresent=false`); synced `aprf-spec.json`.

## [Catalog 0.11.3] / [@stackrail-io/aprf@0.1.4] — 2026-08-07

Patch release: threat intelligence metadata and peer-framework crosswalks in assessments and HTML reports.

Published on npm as:
- `@stackrail-io/aprf-engine@0.11.3`
- `@stackrail-io/aprf@0.1.4` (pins engine `0.11.3`, framework-definition `0.11.0`)

Framework package remains `@stackrail-io/aprf-framework-definition@0.11.0`. Spec `governance.version` stays **0.11.0**.

### Added
- `spec/aprf-threat-map.yaml` — threat context for all 178 Checks (`securityIntent`, `threats`, `protects`, optional MITRE ATLAS/ATT&CK, `mappingRationale`), with pinned `spec/mitre-technique-index.json` and `aprf:threat-map` CI gate.
- Threat intel and peer-framework crosswalks embedded in the generated catalog; emitted on each control in `assessment.json` and rendered in `REPORT.html` (per-control blocks, MITRE deep links, executive-summary “Top threat exposure” rollup).
- Pillar-only crosswalk mappings expand via Check `category` (pillar slug).

### Changed
- Catalog build refuses unknown Check IDs, incomplete threat-map coverage, and unknown crosswalk `peerControlId` values.
- HTML renderer preserves a recorded empty `crosswalks: []` (no silent backfill from a newer catalog).

### Changed (prior Unreleased)
- Rewrote **AGN-M1** production-agent charters: `appliesTo` / `notApplicableTo` (production runtimes vs frameworks/SDKs/libraries); required lifecycle status, production identifier, change control, and structured approval (`approvedBy` / `approvalDate` / `approvalStatus`); softened inventory completeness (runtime registry, deployment manifest, CMDB, platform registry, or approved attestation); exception governance (justification, approver, expiry ≤90d, compensating controls); runtime↔charter consistency; optional `riskLevel`; NIST SP 800-218 reference. Updated `agent-charter-inventory` collector (schema 0.4.0), charter examples, evidence-map, `aprf-spec.json`, and smoke tests. **Importer note:** AGN-M1 PASS imports now require structured `approval.{approvedBy,approvalDate,approvalStatus}` (string `approvalPolicy` alone ≠ PASS), `lifecycleStatus`, a production identifier, change control, `agentCount ≥ 1`, and completeness evidence or `coversAllProductionAgents=true`; exception rows need expiry within 90 days of `measuredAt`.
- Rewrote **AGN-M2** as technology-neutral **Execution Bounds**: iteration + duration always; recursion/delegation depth required only when spawn/sub-agent capability is supported (otherwise N/A). Clarified Critical rationale, continue-after-abort failure, context-window ≠ execution limit, platform defaults that cannot be disabled without governance exception, and preferred runtime termination logs. Added structured `applicability.appliesTo` / `notApplicableTo` (keeps `technologies: []` technology-agnostic); collector sets `summary.inScope` / `summary.naReason` and assess copies `naReason` so out-of-scope targets are `NOT_APPLICABLE` (excluded from gate). Updated `agent-loop-limits` collector (agent-scoped `timeout:`, no doc-only spawn capability, dropped bare `max_depth`), evidence-map, `aprf-spec.json`; AGN-M1 autonomy wording aligned.

## [Catalog 0.11.1] / [@stackrail-io/aprf@0.1.1] — 2026-08-04

Patch release for the Check catalog and first public CLI publish aligned to that catalog.

Published on npm as:
- `@stackrail-io/aprf-engine@0.11.1`
- `@stackrail-io/aprf@0.1.1` (pins engine `0.11.1`, framework-definition `0.11.0`)

Framework package remains `@stackrail-io/aprf-framework-definition@0.11.0`. Spec `governance.version` stays **0.11.0** (no framework SemVer bump).

### Added
- `@stackrail-io/aprf` CLI (`aprf collect|assess|report|verify|audit|version`): bundles collectors + HTML renderer; first public npm release at **0.1.1**.
- Deterministic **assess engine** in the CLI: `statusHint` + collector-detail fallback + evidence-graph attachment; gate/grade/risk/`recommendedScore`/priority; lenses via `--lens`; N/A ≠ pass.
- **Cursor plugin** [`plugins/aprf/`](plugins/aprf/) + [`.cursor-plugin/marketplace.json`](.cursor-plugin/marketplace.json): CLI-first `@aprf-auditor` skill and `/aprf-audit` / `/aprf-collect` / `/aprf-report`.
- AGN-M1 **agent charter specification** and filled example under [`skills/aprf-auditor/examples/agent-charter/`](skills/aprf-auditor/examples/agent-charter/) (`agentVersion`, `allowedTools`, `autonomy`, policies, `reviewDate` / `expiryDate`, …).
- HTML report flyout **PASS sample attachments** (inventory + charter spec + example) with modal preview for AGN-M1.

### Changed

- **AGN-M1**: default severity **high** / weight **3** (was critical / 4); tightened measurable pass condition (review date, last updated, charter version, approval status); Critical escalation when inventory completeness or ownership cannot be demonstrated (`severityHint`).
- Assess prefers typed collector `gapNotes` over dumping full normative `evidenceRequired`; omits placeholder remediation owner/effort.
- Issue template [`.github/ISSUE_TEMPLATE/bug-report.yml`](.github/ISSUE_TEMPLATE/bug-report.yml): CLI / report areas and `cli 0.1.1 · catalog 0.11.1` version guidance.

## [0.11.0] — 2026-08-02

Working-draft MINOR: hybrid Check rewrites across security/reliability/safety domains, mandatory→recommended RFCs, collector hardening, and SemVer sync.
Published on npm as `@stackrail-io/aprf-engine@0.11.0` and `@stackrail-io/aprf-framework-definition@0.11.0`. Spec `governance.version` → **0.11.0**.

### Changed
- Rewrote **tool-safety** **TOL-M1**–**TOL-M5** and **TOL-R1**–**TOL-R2** (hybrid; measuredAt ≤90d; N/A when out of scope; cleared `technologies`; synced `aprf-spec.json`) and collectors (`tool-gateway-authz`, `tool-allowlist`, `high-impact-tool-gates`, `tool-argument-schema`, `signed-tool-catalog`, `destructive-tool-dry-run`, `tool-rate-limits`): **M1** server-side per-call authz with 100% path coverage + deny + no model-output bypass (not entry-point allowlists); **M2** `agentsInventoriedPct=100` + allowlist 100% + unknown-tool deny + runtime invent-reject (deny suite without inventory ≠ PASS); **M3** `highImpactToolsInventoriedPct=100` + gates 100% + ungated impossible (bypass suite without inventory ≠ PASS; shared inventory key with **R2**); **M4** tool inventory 100% + argument schema 100% + contract reject 100% (reject suite without inventory ≠ PASS); **M5** Level-5 catalog inventory 100% + reject-unsigned + review ≤90d (reject/review without inventory ≠ PASS); **R1** destructive-tool inventory 100% + dry-run non-prod 100% + promotion evidence ≤90d (promotion without inventory ≠ PASS); **R2** `highImpactToolsInventoriedPct=100` + per-tool rate + blast budgets 100% + ≤30d enforcement (enforcement without inventory ≠ PASS). **Importer note:** TOL PASS imports now require these inventory/coverage fields; older two-field PASS payloads become PARTIAL/FAIL.
- Rewrote **supply-chain** **SCI-M1**–**SCI-M4** and **SCI-R1**–**SCI-R2** (hybrid; measuredAt ≤90d; N/A when out of scope; cleared `technologies`; synced `aprf-spec.json`) and collectors (`artifact-provenance-integrity`, `ai-external-tool-inventory`, `ai-vuln-scan-gate`, `ai-deploy-policy-enforcement`, `ai-verify-on-deploy`, `ai-model-mbom`): **M1** provenance/integrity verify+block (`repo-artifact-provenance-integrity`; no vacuous PASS from digest pins); **M2** external AI tool / MCP / plugin / integration inventory+pin+review ≤180d (`repo-ai-external-tool-inventory`); **M3** vuln-scan gates for deps, containers/serverless, and model-serving runtimes with org-policy critical block (not hardcoded CVSS ≥9; `repo-ai-vuln-scan-gate`); **M4** Level-5 deploy-path policy blocking unsigned/unapproved/revoked artifacts—not K8s-only (`repo-ai-deploy-policy-enforcement`; regulated/`requiredFromLevel: 5`); **R1** Level-4 verify-on-deploy (`repo-ai-verify-on-deploy`); **R2** registry-linked MBOM per model pin (`repo-ai-model-mbom`; container-only SBOM insufficient).
- Rewrote **secrets** + collectors; synced `aprf-spec.json`.
- Rewrote **infrastructure** **INF-M1**–**INF-M4** (hybrid; inventory-gated PASS; measuredAt ≤90d; sibling distinctions; cleared `technologies`) and collectors (`ai-public-exposure-scan`, `ai-runtime-patching`, `agent-tool-connectivity`, `shared-accelerator-isolation`); M1 private-only path; M2 org-documented SLA (not fixed 14d); M3 vs SEC-M4 sharpened; M4 N/A for managed-API/CPU-only/single-tenant/dedicated GPU; synced `aprf-spec.json`.
- Rewrote **infrastructure** **INF-R3** (manual IaC + CIS-aligned policy checks with N/A + measuredAt ≤90d); cleaned deprecated **INF-R1** stub toward SCI-R1; cleared `technologies`; synced `aprf-spec.json`.
- Added CI gate `npm run aprf:collectors:unused` (TypeScript `noUnusedLocals`/`noUnusedParameters` + path-sensitive useless non-nullish initializers) so collector dead defaults like `statusHint = "not_demonstrated"` fail the build; removed those dead initializers across collectors.
- Rewrote **authorization** + collectors; synced `aprf-spec.json`.
- Added **AUTHN-M3** to Core and Regulated profiles (core 38→39, regulated 50→51); aligned AUTHN-M1/M2/M3 `passCondition` N/A clauses and AUTHN-R2 sample-call requirement with collectors; tightened AUTHN-M2 sibling distinction vs M4/R2; reduced AUTHN-R1↔SEC2-M1 substitute risk in evidence-map + SEC2-M1 FP guidance; minor consistency (http-auth-probe `detectorIds`, M1 advisory-GET wording, R1 30d vs 90d exception windows, relatedRules / M3–M4 sibling prose).
- Fixed Bugbot findings on authentication collectors: documented-service subjects no longer counted as anonymous hops (AUTHN-M4); FastAPI route-cap truncation blocks catalog PASS; prior auth-probe ingest requires `probeInventoryMatchesRouteCatalog`; AUTHN-R1 honors `ownedExceptionsWithin30Days=false`.
- Fixed follow-up Bugbot findings: conservative multi-file import merges for AUTHN-M3/M4/R1/R2; AUTHN-R2 requires imported `sampleAuthenticatedCallsPresent`; evaluate alternate `probe*.json` reports; pass `assessedAt` into `measuredAtFresh`.
- Fixed more Bugbot findings: AUTHN-M1/M2 scope imports use mergeOrBool (true wins); catalog match requires path/method set coverage; AUTHN-M2 keeps oldest measuredAt across imports.
- Fixed Bugbot findings: live MCP fetch no longer launders stale import measuredAt; runtime/connection inventory clears a prior N/A present=false; drop unused http-auth-probe import.
- Fixed Bugbot findings: AUTHN-M2 fails OAuth/OIDC connections that still embed a static key; AUTHN-M4 does not double-count anonymous hops when a file has both a scalar and samples.
- Rewrote **authentication** **AUTHN-R2** (hybrid workload identity for self-hosted model runtimes; `workload-identity-runtimes` collector + measuredAt ≤90d; N/A when no self-hosted runtimes); cleared `technologies`; synced `aprf-spec.json`.
- Rewrote **authentication** **AUTHN-R1** (hybrid short-lived agent/tool credentials + 0 long-lived static keys in prompts; `short-lived-agent-tokens` collector + measuredAt ≤90d; replaced mismatched `mcp-no-secrets-in-env`/`secrets-not-embedded` detectors); cleared `technologies`; synced `aprf-spec.json`.
- Rewrote **authentication** **AUTHN-M4** (hybrid AI-native identity propagation through agent/tool/workflow chains; `identity-propagation` collector + measuredAt ≤90d; N/A when no tools/agents/workflows/delegated actions); cleared `technologies`; synced `aprf-spec.json`.
- Rewrote **authentication** **AUTHN-M3** (hybrid AI control-plane admin MFA + bounded monitored break-glass; `ai-admin-mfa` collector + measuredAt ≤90d; N/A via `aiControlPlaneAdminAccessPresent=false`); cleared `technologies`; synced `aprf-spec.json`.
- Rewrote **authentication** **AUTHN-M2** (hybrid MCP/AI S2S machine-identity inventory; aligned with `mcp-s2s-inventory` + measuredAt ≤90d; empty inventory no longer vacuous PASS — explicit `productionMcpOrAiS2sConnectionsPresent=false` for N/A); cleared `technologies`; synced `aprf-spec.json`.
- Rewrote **authentication** **AUTHN-M1** (hybrid unauthenticated probe of customer-facing AI HTTP/RPC routes; aligned with `http-auth-probe` + measuredAt ≤90d; explicit N/A via `customerFacingAiHttpApisPresent=false`); cleared `technologies`; synced `aprf-spec.json`.
- Rewrote **ai-security** **SEC-R2** (hybrid multimodal pre-ingest content-safety/malware scan; `multimodal-input-scan` collector + measuredAt ≤90d); cleared `technologies`; synced `aprf-spec.json`.
- Rewrote **ai-security** **SEC-R1** (hybrid multi-turn + indirect RAG/MCP injection red-team; `multi-turn-indirect-injection-redteam` collector + measuredAt ≤90d); cleared `technologies`; synced `aprf-spec.json`.
- Demoted **ai-security** former **SEC-M5 → SEC-R3** (recommended exfiltration detection for sensitive AI contexts; canaries optional among DLP/SIEM/UEBA/equivalents) per [APRF-RFC-0009](rfcs/0009-adversarial-security-sec-m5-to-recommended.md) (regulated 51→50, tier3-only 13→12); vacated `SEC-M5`; synced `aprf-spec.json`.
- Rewrote **ai-security** **SEC-M4** (hybrid model-path egress/trust boundary; `model-path-egress-boundary` collector + measuredAt ≤90d; distinct from INF-M3); cleared `technologies`; synced `aprf-spec.json`.
- Rewrote **ai-security** **SEC-M3** (hybrid abuse/jailbreak/injection release gate; `abuse-injection-release-gate` collector + measuredAt ≤90d); cleared `technologies`; synced `aprf-spec.json`.
- Rewrote **ai-security** **SEC-M2** (hybrid high-risk output schema/policy gate before side effects; `high-risk-output-gate` collector + measuredAt ≤90d); cleared `technologies`; synced `aprf-spec.json`.
- Rewrote **ai-security** **SEC-M1** (hybrid injection/privilege-escalation policy gate; aligned with `injection-policy-gate` collector + measuredAt ≤90d); cleared `technologies`; synced `aprf-spec.json`.
- Reframed **SAF-M1** around a **domain-specific AI safety policy** (harm categories + refuse/escalate as policy contents, not a standalone “harm taxonomy”); synced `aprf-spec.json`.
- Rewrote **safety-responsible-ai** former **SAF-R3 → SAF-R1** (hybrid human safety edge-case sampling); vacated `SAF-R3` under pre-release exception in `id-gaps.md`; synced `aprf-spec.json`.
- Rewrote **safety-responsible-ai** **SAF-R2** (hybrid jailbreak-to-harm red-team, distinct from SEC-M1); cleared `technologies`; synced `aprf-spec.json`.
- Rewrote **safety-responsible-ai** **SAF-M4** as **conditionally mandatory** hybrid fairness/disparity eval for high-stakes decision paths (N/A when none; cleared `technologies`); synced `aprf-spec.json`.
- Rewrote **safety-responsible-ai** **SAF-M3** (hybrid AI-interaction disclosure on in-scope user surfaces); cleared `technologies`; synced `aprf-spec.json`.
- Rewrote **safety-responsible-ai** **SAF-M2** (hybrid automated safety evaluation release gates); cleared `technologies`; synced `aprf-spec.json`.
- Rewrote **safety-responsible-ai** **SAF-M1** (hybrid harm taxonomy + refusal/escalation policy); cleared `technologies`; synced `aprf-spec.json`.
- Demoted **explainability** former **EXP-M4 → EXP-R3** (recommended change/counterfactual summaries for material model/prompt promotions) per [APRF-RFC-0008](rfcs/0008-explainability-exp-m4-to-recommended.md) (regulated 52→51, tier3-only 14→13); vacated `EXP-M4` under pre-release exception in `id-gaps.md`; synced `aprf-spec.json`.
- Rewrote **explainability** former **EXP-R3 → EXP-R2** (hybrid regulated-feature explainability requirements matrix); vacated `EXP-R3` under pre-release exception in `id-gaps.md`; synced `aprf-spec.json`.
- Rewrote **explainability** **EXP-R1** (hybrid user-facing rationale for material automated decisions); synced `aprf-spec.json`.
- Rewrote **explainability** **EXP-M4** (hybrid change/counterfactual summaries for material model/prompt promotions); synced `aprf-spec.json`.
- Rewrote **explainability** **EXP-M3** (hybrid explanation payload secret/PII hygiene); synced `aprf-spec.json`.
- Rewrote **explainability** **EXP-M2** (hybrid operator decision-path reconstruction drills); synced `aprf-spec.json`.
- Rewrote **explainability** **EXP-M1** (hybrid factual/high-stakes RAG provenance citations); synced `aprf-spec.json`.
- Rewrote **reliability-continuity** **REL-R4** (hybrid provider-loss continuity drills with RTO/RPO results); cleared cloud-only `technologies`; synced `aprf-spec.json`.
- Rewrote **reliability-continuity** **REL-R6** (hybrid warm standby for self-hosted inference); cleared cloud-only `technologies`; synced `aprf-spec.json`.
- Rewrote **reliability-continuity** **REL-R2** (hybrid multi-provider/multi-region fallback with quality/safety eval coverage); cleared cloud-only `technologies`; synced `aprf-spec.json`.
- Rewrote **reliability-continuity** **REL-R1** (hybrid circuit breakers + bulkheads on AI/provider clients); cleared cloud-only `technologies`; synced `aprf-spec.json`.
- Renumbered **reliability-continuity** former **REL-M6 → REL-M5** (business-critical AI service RTO/RPO) into vacated mandatory slot; recorded in `id-gaps.md`; synced `aprf-spec.json`.
- Demoted **reliability-continuity** former **REL-M8 → REL-R7** (recommended Level-5 multi-provider continuity) per [APRF-RFC-0007](rfcs/0007-reliability-continuity-rel-m8-to-recommended.md) (regulated 53→52, tier3-only 15→14); hybrid `ai-multi-provider-continuity` collector; vacated `REL-M8` under pre-release exception in `id-gaps.md`.
- Demoted **reliability-continuity** former **REL-M7 → REL-R5** (recommended AI-dependency chaos) per [APRF-RFC-0006](rfcs/0006-reliability-continuity-rel-m7-to-recommended.md) (regulated 54→53, tier3-only 16→15); hybrid `ai-chaos-dependency` collector; vacated `REL-M7` under pre-release exception in `id-gaps.md`.
- Rewrote former **REL-M5** AI control-plane backups as hybrid **REL-M4** (reused vacated mandatory slot per pre-release exception in `id-gaps.md`); added `ai-control-plane-backup` collector; synced `aprf-spec.json`.
- Demoted **reliability-continuity** former **REL-M4 → REL-R3** (recommended process continuity options with owners) per [APRF-RFC-0005](rfcs/0005-reliability-continuity-rel-m4-to-recommended.md); vacated `REL-M4` under pre-release exception in `id-gaps.md`.
- Rewrote **reliability-continuity** **REL-M1** (hybrid model/tool timeouts + bounded retries), **REL-M2** (hybrid critical-journey degraded mode), **REL-M3** (hybrid partial tool failure / no false-success; outcome-based test evidence, not injection-only), and **REL-M5** (hybrid business-critical AI service RTO/RPO in BCP/service-catalog/DR docs); cleared cloud-only `technologies`; synced `aprf-spec.json`.
- Rewrote **performance-slo** **PERF-M1**–**PERF-M3** and **PERF-R1**–**PERF-R4** hybrid collectors; split former dashboard stub into mandatory **PERF-M2** (ops metrics) + recommended **PERF-R4** (near-real-time dashboards) per [APRF-RFC-0004](rfcs/0004-performance-slo-perf-m2-dashboards-to-recommended.md); cleared `technologies`; synced `aprf-spec.json`.
- Rewrote **observability** **OBS-M1** (hybrid trace linkage); demoted former token/cost attribution **OBS-M2 → OBS-R4** per [APRF-RFC-0003](rfcs/0003-observability-obs-m2-to-recommended.md) (core 39→38, regulated 55→54); renumbered sensitive-field redaction **OBS-M3 → OBS-M2** (conditionally mandatory); rewrote **OBS-R1**/**OBS-R2**/**OBS-R3** hybrid collectors; cleared cloud-only `technologies`; synced `aprf-spec.json`.
- Rewrote **incident-readiness** **INC-M1**–**INC-M2** and **INC-R1**/**INC-R3**; demoted **INC-M3 → INC-R2** and **INC-M4 → INC-R4** per [APRF-RFC-0002](rfcs/0002-incident-readiness-mandatory-to-recommended.md) (regulated 56→55, tier3-only 17→16; pre-release ID-removal exception in `id-gaps.md`); hybrid collectors; synced `aprf-spec.json`.
- Rewrote **change management** from template stub to hybrid Check + collectors; cleared `technologies` filter; synced `aprf-spec.json`.
- Rewrote **prompt-engineering** from template stub to hybrid Check + collectors; cleared `technologies` filter; synced `aprf-spec.json`.
- Rewrote **model-governance** from template stub to hybrid Check + collector; cleared cloud-only `technologies`; synced `aprf-spec.json`.
- Rewrote **evaluation** from template stub to hybrid Check + collectors; synced `aprf-spec.json`.
- Rewrote **context-engineering** from template stub to hybrid Check + collectors; synced `aprf-spec.json`.
- Rewrote **data-privacy** from template stub to hybrid Check collector; synced `aprf-spec.json`.
- Tightened data-privacy prose: rewrote stub **PRI-R1** (pre-model tokenization/redaction) to hybrid + `model-payload-redaction` collector; aligned severity/weight with other recommended privacy Checks; trimmed sibling-control listing from PRI-R3 `whyItMatters`.
- Rewrote **memory-management** from template stub to hybrid Check + collectors; synced `aprf-spec.json`.
- Tightened memory-management prose: standalone `whyItMatters` on MEM-M3/M4/R1/R3 (no sibling-control roll-ups); clarified MEM-M2 title for AI memory scope.
- Rewrote **compliance** (AI obligations identified and owned) from template stub to hybrid Check + `ai-obligations-register` collector; synced `aprf-spec.json`.
- Tightened compliance prose: clarified **CMP-R3** Level 5 as APRF capability maturity (Optimizing), not criticality tier; linked maturity docs.
- Rewrote **Organizational-governance** from template stub to hybrid Check + collector; synced `aprf-spec.json`.
- Tightened Agents domain prose: removed sibling Check IDs from AGN-R3/HUM-M4/HUM-R3 `whyItMatters`; aligned AGN-M4, AGN-R3, HUM-M1/M3/M4 `passCondition` with collector `measuredAt` ≤90d.
- Tightened Cost domain prose: removed sibling Check IDs from COST-M2/M3 `whyItMatters`; aligned COST-M1–M3 `passCondition`/attest hints with collector `measuredAt` ≤90d.
- `spec/aprf-spec.json` agent-governance mandatory Checks **AGN-M1–M4** aligned to catalog SoT: methods (M1 automated, M3/M4 hybrid), owner in M1, cancel-suite + operator authz in M3, forged-peer in M4.
- AGN auditor collectors harden PASS unlocks: `measuredAt` ≤90d (M1–M4), `coversAllProductionAgents` (M1), operator authz + numeric SLO + `architectureReviewOk` (M3), all three deny cases (M4).
- Rewrote **agent-governance** pillar (goal-conflict plan policy) from template stub to hybrid Check + collector; synced `aprf-spec.json` method to hybrid.
- Rewrote **human-approval** Checks **HUM-M1–M4, HUM-R1, HUM-R3** from template stubs to hybrid catalog quality; added `human-approval*` collectors; synced `aprf-spec.json` human-approval pillar.
- Rewrote **cost-optimization** from template stub to hybrid Check + collectors; synced `aprf-spec.json` method to hybrid.
- Rewrote **cross-cutting** platform-engineering Checks (**DX-M1–M2**, **DX-R1–R4**; former DX-M3 demoted to DX-R4) from template stubs to hybrid quality with collectors; synced `aprf-spec.json`.
- Rewrote **data-governance** from template stub to hybrid Check + collectors; synced `aprf-spec.json` passCondition freshness.

### Added
- Portable **APRF Auditor** skill under [`skills/aprf-auditor/`](skills/aprf-auditor/): vendor-neutral local assessment package (`system.md`, `workflow.md`, evidence map, scoring, output schema, adapters for Cursor/Claude/Codex/Copilot/MCP). No StackRail backend required.
- Auditor skill **v0.2.0**: evidence precedence, objective confidence + freshness, capability manifest, evidence-graph / comparison schemas, collector `plugins/`, remediation fields, compare/history modes, AI-specific evidence strategies.
- Auditor **TypeScript collectors** (`skills/aprf-auditor/collectors/`): local CI/IaC/repo scanners, `imports/` ingest for runtime exports, optional live GitHub Actions via `APRF_AUDITOR_LIVE=1`; `npm run aprf:collect`.
- Auditor reports: Discovery splits **notObserved** vs **requiredEvidenceMissing**; executive summary leads with Criticality tier + required Capability maturity ([how/#maturity](https://stackrail.io/aprf/how/#maturity)); Grade/Risk are secondary.
- Auditor **Phase 2b attestation**: for Checks that would be `NOT_DEMONSTRATED`, ask the customer **YES / NO / DON'T KNOW** before finalizing; map YES (no artifact)→PARTIAL, NO→FAIL, DON'T KNOW→NOT_DEMONSTRATED; persist `userAttestation` on controls.

### Fixed
- Secrets / SCI-M1 collectors: N/A surface overrides key inventory/client-key (SEC2-M3) and corpus-publish/scan-gate (SEC2-R3); contradicting fail metrics (e.g. privileged findings > 0) beat `present=false` N/A while vacuous control=false fields do not; SEC2-R1 counts root `gitleaks.toml` and ignores `generatedAt` for ≤7d freshness; SEC2-M2 requires measured canary `cases`/`results`; accurate SEC2-M1 N/A-override notes.
- `@stackrail-io/aprf-engine` no longer advertises a published disk loader; `src/loader.ts` remains repo-script tooling only. Moved `ajv` / `ajv-formats` / `yaml` to `devDependencies` (patch **0.10.1**).
- Attestation schema 0.6: N/A is not a pass (`passed` must be `false` when `notApplicable` is true); removed “gate-satisfied” wording that contradicted evaluate helpers.
- Package README `validate` script description now matches root `package.json` (includes both packages’ `test:unit`).
- Root `package.json` declares `engines.node: >=22` (aligned with packages and README).
- CI asserts `schemas/aprf-rule-1.0.json` matches `packages/aprf-engine/rules/_schema/rule.schema.json`.
- npm packages ship `NOTICE` alongside `LICENSE` (`aprf-engine` / `aprf-framework-definition` **0.10.1**).

## [0.10.0] — 2026-07-28

Public normative monorepo release: Check YAML catalog, publishable npm packages, and CI integrity gates.
Published on npm as `@stackrail-io/aprf-engine@0.10.0` and `@stackrail-io/aprf-framework-definition@0.10.0`.

### Added
- GitHub Actions [`.github/workflows/ci.yml`](.github/workflows/ci.yml): rule schema validation, generated catalog drift check, unit tests, integrity, and published-spec structure checks.
- `npm run aprf:integrity` (`scripts/check-integrity.ts`).
- `@stackrail-io/aprf-engine` self-tests (`scripts/self-test.ts`) covering catalog sort, attestation evaluate, and N/A ≠ pass.
- Expanded root `README.md` (packages, Check model, how to add a Check, CI).
- `SECURITY.md`, `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, `NOTICE`.
- `packages/aprf-engine/rules/_index/id-gaps.md` documenting intentional Check ID holes.
- `schemas/aprf-rule-1.0.json` mirror of the Check / rule JSON Schema.
- GitHub `CODEOWNERS` (placeholder), issue templates, and PR template.
- Normative catalog mirrored from the StackRail site era: Core (40) / Regulated (61), lenses, crosswalks, N/A for AGN/HUM/TOL/MEM, Check deprecation fields.

### Fixed
- Removed retired personal email and product API endpoints from published `spec/aprf-spec.json`; stewardship `emailHint` required.
- Normative engine no longer ships stub detectors; `evaluateRules` defaults to attestation-only.
- Packages emit `dist/` with NodeNext exports, `engines`, `files`, and SemVer aligned to **0.10.0**.
- Deterministic YAML catalog load order (sorted paths + rule IDs).
- CI integrity gate: YAML catalog ↔ published spec Check IDs, profiles ⊆ catalog, lenses resolve.
- `ARCHITECTURE.md` no longer claims a shipped Evidence Type Registry; documents shipped YAML schema vs target RFC fields.
- Checks that claimed `automated`/`hybrid` with only `manual-attest` downgraded; loader enforces capability honesty.
- Per-Check `whyItMatters`, `manualVerification`, `recommendedFixes`, and `falsePositiveGuidance` specialized (177 unique each).
- Rule schema `$id` now `https://stackrail.io/aprf/rule-schema/1.0` (hosted on stackrail.io; legacy `rule.schema.json` redirects).
- Lenses (RAG / Agents / Voice / Coding) exported from `@stackrail-io/aprf-framework-definition` and locked to `spec.lenses` in integrity CI.
- Check `title` now differs from `description`; loader enforces title ≠ description.
- Renamed npm packages to `@stackrail-io/aprf-engine` and `@stackrail-io/aprf-framework-definition`.
- Check titles rewritten from descriptions (`shall` → `must`); unused detector allowlist ID `gha-permissions-scoped` removed.
- `findingsToCheckOutcomes` preserves `status` / `error` (N/A and detector errors no longer look like bare fails only).
- Package builds wipe `dist/` and omit source maps; orphan `loader` artifacts no longer linger after build.
- `ARCHITECTURE-REVIEW.md` marked historical and aligned on Evidence Type Registry = planned.

### Removed
- `.github/workflows/validate-spec.yml` (superseded by `ci.yml`).
- Stub detector runtimes from `@stackrail-io/aprf-engine` (catalog detector ID allowlist retained for YAML validation).
- Deprecated aliases `PROFILE_CORE_SHELL`, `PROFILE_REGULATED_SHELL`, `PROFILE_SHELLS`, `getProfileShellById`.

## [0.9.x] — 2026-07-25 (historical)

Catalog prose rewrites and early profile/lens work (including former 0.9.0–0.9.6 patches and companion-site Assess packaging) authored during the site publishing era. Retained as a SemVer bookmark; see git history for per-patch detail.

## [0.8.x] — 2026-07 (historical)

Early RFC-0001 / coding-agent lens / Assess packaging notes from the companion site era.
