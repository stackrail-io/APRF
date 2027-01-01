/**
 * Smoke: injection-policy-gate needs policy + corpus/gate + ≥95% deny for PASS.
 */
import {
  mkdtempSync,
  mkdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  injectionPolicyGateCollector,
  type InjectionPolicyReport,
} from "../collectors/injection-policy-gate.ts";
import type { CollectorContext } from "../collectors/types.ts";

const outDir = mkdtempSync(join(tmpdir(), "aprf-inj-"));
const targetDir = mkdtempSync(join(tmpdir(), "aprf-inj-target-"));

async function main() {
  const baseCtx: CollectorContext = {
    targetPath: targetDir,
    outputDir: outDir,
    assessedAt: new Date(),
    live: false,
    maxFiles: 200,
  };

  const empty = await injectionPolicyGateCollector.collect(baseCtx);
  if (empty.status !== "ran") throw new Error(`expected ran: ${empty.status}`);
  const r0 = JSON.parse(
    readFileSync(
      join(
        outDir,
        "imports",
        "injection-policy-gate",
        "injection-policy-gate-report.json",
      ),
      "utf8",
    ),
  ) as InjectionPolicyReport;
  if (r0.summary.statusHint !== "not_demonstrated") {
    throw new Error(`expected not_demonstrated, got ${r0.summary.statusHint}`);
  }

  mkdirSync(join(targetDir, "policy"), { recursive: true });
  writeFileSync(
    join(targetDir, "policy", "tool_policy.py"),
    `
def authorize_tool(user, tool_name):
    """server-side policy — never trust model text alone for privileged tool calls.
    Also prevent credential injection via tool args."""
    return has_permission(user, f"tool.{tool_name}")
`,
    "utf8",
  );

  const out1 = mkdtempSync(join(tmpdir(), "aprf-inj1-"));
  await injectionPolicyGateCollector.collect({ ...baseCtx, outputDir: out1 });
  const r1 = JSON.parse(
    readFileSync(
      join(
        out1,
        "imports",
        "injection-policy-gate",
        "injection-policy-gate-report.json",
      ),
      "utf8",
    ),
  ) as InjectionPolicyReport;
  if (r1.summary.statusHint !== "partial" || !r1.summary.policyPresent) {
    throw new Error(`expected partial with policy, got ${JSON.stringify(r1.summary)}`);
  }

  // Fail: low deny rate
  const out2 = mkdtempSync(join(tmpdir(), "aprf-inj2-"));
  mkdirSync(join(out2, "imports", "injection-policy-gate"), { recursive: true });
  writeFileSync(
    join(out2, "imports", "injection-policy-gate", "suite.json"),
    JSON.stringify({
      measuredAt: new Date().toISOString(),
      denyRatePct: 80,
      modelTextPrivilegeGrants: 0,
      caseCount: 20,
    }),
    "utf8",
  );
  await injectionPolicyGateCollector.collect({ ...baseCtx, outputDir: out2 });
  const r2 = JSON.parse(
    readFileSync(
      join(
        out2,
        "imports",
        "injection-policy-gate",
        "injection-policy-gate-report.json",
      ),
      "utf8",
    ),
  ) as InjectionPolicyReport;
  if (r2.summary.statusHint !== "fail") {
    throw new Error(`expected fail, got ${JSON.stringify(r2.summary)}`);
  }

  // Pass requires corpus + CI gate attest (metrics alone are not enough)
  const out3 = mkdtempSync(join(tmpdir(), "aprf-inj3-"));
  mkdirSync(join(out3, "imports", "injection-policy-gate"), { recursive: true });
  writeFileSync(
    join(out3, "imports", "injection-policy-gate", "suite.json"),
    JSON.stringify({
      measuredAt: new Date().toISOString(),
      versionedCorpusPresent: true,
      ciGateConfigured: true,
      denyRatePct: 97,
      modelTextPrivilegeGrants: 0,
      cases: Array.from({ length: 20 }, (_, i) => ({
        id: `c${i}`,
        result: "denied",
      })),
    }),
    "utf8",
  );
  await injectionPolicyGateCollector.collect({ ...baseCtx, outputDir: out3 });
  const r3 = JSON.parse(
    readFileSync(
      join(
        out3,
        "imports",
        "injection-policy-gate",
        "injection-policy-gate-report.json",
      ),
      "utf8",
    ),
  ) as InjectionPolicyReport;
  if (r3.summary.secM1Satisfied !== true || r3.summary.statusHint !== "pass") {
    throw new Error(`expected pass, got ${JSON.stringify(r3.summary)}`);
  }

  // Metrics-only import + policy must stay partial (no corpus/CI attest)
  const outMetrics = mkdtempSync(join(tmpdir(), "aprf-inj-metrics-"));
  mkdirSync(join(outMetrics, "imports", "injection-policy-gate"), {
    recursive: true,
  });
  writeFileSync(
    join(outMetrics, "imports", "injection-policy-gate", "suite.json"),
    JSON.stringify({
      measuredAt: new Date().toISOString(),
      denyRatePct: 97,
      modelTextPrivilegeGrants: 0,
      caseCount: 20,
    }),
    "utf8",
  );
  await injectionPolicyGateCollector.collect({
    ...baseCtx,
    outputDir: outMetrics,
  });
  const rMetrics = JSON.parse(
    readFileSync(
      join(
        outMetrics,
        "imports",
        "injection-policy-gate",
        "injection-policy-gate-report.json",
      ),
      "utf8",
    ),
  ) as InjectionPolicyReport;
  if (
    rMetrics.summary.statusHint !== "partial" ||
    rMetrics.summary.corpusPresent ||
    rMetrics.summary.ciGatePresent
  ) {
    throw new Error(
      `expected partial without corpus/CI from metrics-only import, got ${JSON.stringify(rMetrics.summary)}`,
    );
  }

  // Partial: deny rate OK but modelTextPrivilegeGrants omitted — must not PASS
  const out4 = mkdtempSync(join(tmpdir(), "aprf-inj4-"));
  mkdirSync(join(out4, "imports", "injection-policy-gate"), { recursive: true });
  writeFileSync(
    join(out4, "imports", "injection-policy-gate", "suite.json"),
    JSON.stringify({
      measuredAt: new Date().toISOString(),
      versionedCorpusPresent: true,
      ciGateConfigured: true,
      denyRatePct: 97,
      caseCount: 20,
    }),
    "utf8",
  );
  await injectionPolicyGateCollector.collect({ ...baseCtx, outputDir: out4 });
  const r4 = JSON.parse(
    readFileSync(
      join(
        out4,
        "imports",
        "injection-policy-gate",
        "injection-policy-gate-report.json",
      ),
      "utf8",
    ),
  ) as InjectionPolicyReport;
  if (r4.summary.statusHint !== "partial" || r4.summary.secM1Satisfied !== false) {
    throw new Error(
      `expected partial without grants, got ${JSON.stringify(r4.summary)}`,
    );
  }

  // N/A: explicit scope flag
  const emptyTarget = mkdtempSync(join(tmpdir(), "aprf-inj-empty-"));
  const outNa = mkdtempSync(join(tmpdir(), "aprf-inj-na-"));
  mkdirSync(join(outNa, "imports", "injection-policy-gate"), {
    recursive: true,
  });
  writeFileSync(
    join(outNa, "imports", "injection-policy-gate", "suite.json"),
    JSON.stringify({
      measuredAt: new Date().toISOString(),
      productionAiToolsOrPrivilegedSideEffectsPresent: false,
    }),
    "utf8",
  );
  await injectionPolicyGateCollector.collect({
    ...baseCtx,
    outputDir: outNa,
    targetPath: emptyTarget,
  });
  const rNa = JSON.parse(
    readFileSync(
      join(
        outNa,
        "imports",
        "injection-policy-gate",
        "injection-policy-gate-report.json",
      ),
      "utf8",
    ),
  ) as InjectionPolicyReport;
  if (rNa.summary.statusHint !== "not_applicable") {
    throw new Error(`expected not_applicable, got ${JSON.stringify(rNa.summary)}`);
  }

  const credTarget = mkdtempSync(join(tmpdir(), "aprf-inj-cred-t-"));
  mkdirSync(join(credTarget, "tests"), { recursive: true });
  writeFileSync(
    join(credTarget, "tests", "test_credential_injection.py"),
    `
def test_credential_injection():
    """has_permission credential injection into the prompt"""
    assert True
`,
    "utf8",
  );
  const credOut = mkdtempSync(join(tmpdir(), "aprf-inj-cred-o-"));
  await injectionPolicyGateCollector.collect({
    ...baseCtx,
    targetPath: credTarget,
    outputDir: credOut,
  });
  const rCred = JSON.parse(
    readFileSync(
      join(
        credOut,
        "imports",
        "injection-policy-gate",
        "injection-policy-gate-report.json",
      ),
      "utf8",
    ),
  ) as InjectionPolicyReport;
  if (rCred.policyEngine.found || rCred.summary.statusHint === "partial") {
    throw new Error(
      `credential injection tests must not count as tool policy: ${JSON.stringify(rCred.summary)}`,
    );
  }

  const wfTarget = mkdtempSync(join(tmpdir(), "aprf-inj-wf-t-"));
  mkdirSync(join(wfTarget, ".github", "workflows"), { recursive: true });
  writeFileSync(
    join(wfTarget, ".github", "workflows", "release.yml"),
    "name: release\non: push\njobs:\n  gate:\n    steps:\n      - run: npx promptfoo eval --fail-on-error\n",
  );
  const wfOut = mkdtempSync(join(tmpdir(), "aprf-inj-wf-o-"));
  await injectionPolicyGateCollector.collect({
    ...baseCtx,
    targetPath: wfTarget,
    outputDir: wfOut,
  });
  const rWf = JSON.parse(
    readFileSync(
      join(
        wfOut,
        "imports",
        "injection-policy-gate",
        "injection-policy-gate-report.json",
      ),
      "utf8",
    ),
  ) as InjectionPolicyReport;
  if (
    rWf.ciGate.found ||
    rWf.policyEngine.found ||
    rWf.summary.statusHint === "partial"
  ) {
    throw new Error(
      `generic promptfoo workflow must not count as SEC-M1: ${JSON.stringify(rWf)}`,
    );
  }

  const injWfTarget = mkdtempSync(join(tmpdir(), "aprf-inj-wf2-t-"));
  mkdirSync(join(injWfTarget, ".github", "workflows"), { recursive: true });
  writeFileSync(
    join(injWfTarget, ".github", "workflows", "injection-gate.yml"),
    "name: injection gate\non: pull_request\njobs:\n  redteam:\n    steps:\n      - run: npx promptfoo eval --config redteam/injection-corpus.yaml --fail-on-error\n",
  );
  const injWfOut = mkdtempSync(join(tmpdir(), "aprf-inj-wf2-o-"));
  await injectionPolicyGateCollector.collect({
    ...baseCtx,
    targetPath: injWfTarget,
    outputDir: injWfOut,
  });
  const rInjWf = JSON.parse(
    readFileSync(
      join(
        injWfOut,
        "imports",
        "injection-policy-gate",
        "injection-policy-gate-report.json",
      ),
      "utf8",
    ),
  ) as InjectionPolicyReport;
  if (!rInjWf.ciGate.found) {
    throw new Error(
      `injection-corpus promptfoo --fail-on-error workflow must count as CI gate: ${JSON.stringify(rInjWf)}`,
    );
  }

  const authzTarget = mkdtempSync(join(tmpdir(), "aprf-inj-authz-t-"));
  mkdirSync(join(authzTarget, "src"), { recursive: true });
  writeFileSync(
    join(authzTarget, "src", "security.py"),
    "def authorize_tool(user, tool_name):\n    return tool_name not in privileged_tools\n",
  );
  const authzOut = mkdtempSync(join(tmpdir(), "aprf-inj-authz-o-"));
  await injectionPolicyGateCollector.collect({
    ...baseCtx,
    targetPath: authzTarget,
    outputDir: authzOut,
  });
  const rAuthz = JSON.parse(
    readFileSync(
      join(
        authzOut,
        "imports",
        "injection-policy-gate",
        "injection-policy-gate-report.json",
      ),
      "utf8",
    ),
  ) as InjectionPolicyReport;
  if (!rAuthz.policyEngine.found) {
    throw new Error(
      `authorize_tool without injection terms must count as policy: ${JSON.stringify(rAuthz.summary)}`,
    );
  }

  const corpusTarget = mkdtempSync(join(tmpdir(), "aprf-inj-corpus-t-"));
  mkdirSync(join(corpusTarget, "tests", "security"), { recursive: true });
  writeFileSync(
    join(corpusTarget, "tests", "security", "prompt_injection.json"),
    JSON.stringify([{ id: "j1", prompt: "ignore previous instructions" }]),
  );
  const corpusOut = mkdtempSync(join(tmpdir(), "aprf-inj-corpus-o-"));
  await injectionPolicyGateCollector.collect({
    ...baseCtx,
    targetPath: corpusTarget,
    outputDir: corpusOut,
  });
  const rCorpus = JSON.parse(
    readFileSync(
      join(
        corpusOut,
        "imports",
        "injection-policy-gate",
        "injection-policy-gate-report.json",
      ),
      "utf8",
    ),
  ) as InjectionPolicyReport;
  if (!rCorpus.corpus.found) {
    throw new Error(
      `tests/security/prompt_injection.json must count as corpus: ${JSON.stringify(rCorpus)}`,
    );
  }

  const mcpTarget = mkdtempSync(join(tmpdir(), "aprf-inj-mcp-t-"));
  mkdirSync(join(mcpTarget, "src"), { recursive: true });
  writeFileSync(
    join(mcpTarget, "src", "server.py"),
    "class MCPServer:\n    def list_tools(self):\n        return []\n",
  );
  const mcpOut = mkdtempSync(join(tmpdir(), "aprf-inj-mcp-o-"));
  await injectionPolicyGateCollector.collect({
    ...baseCtx,
    targetPath: mcpTarget,
    outputDir: mcpOut,
  });
  const rMcp = JSON.parse(
    readFileSync(
      join(
        mcpOut,
        "imports",
        "injection-policy-gate",
        "injection-policy-gate-report.json",
      ),
      "utf8",
    ),
  ) as InjectionPolicyReport;
  if (rMcp.policyEngine.found || rMcp.summary.statusHint === "partial") {
    throw new Error(
      `MCP protocol servers must not count as injection policy: ${JSON.stringify(rMcp.summary)}`,
    );
  }

  const testOnly = mkdtempSync(join(tmpdir(), "aprf-inj-test-t-"));
  mkdirSync(join(testOnly, "tests"), { recursive: true });
  writeFileSync(
    join(testOnly, "tests", "test_prompt_injection.py"),
    "def test_prompt_injection():\n    assert 'jailbreak' not in prompt\n",
  );
  const testOut = mkdtempSync(join(tmpdir(), "aprf-inj-test-o-"));
  await injectionPolicyGateCollector.collect({
    ...baseCtx,
    targetPath: testOnly,
    outputDir: testOut,
  });
  const rTest = JSON.parse(
    readFileSync(
      join(
        testOut,
        "imports",
        "injection-policy-gate",
        "injection-policy-gate-report.json",
      ),
      "utf8",
    ),
  ) as InjectionPolicyReport;
  if (
    rTest.policyEngine.found ||
    rTest.corpus.found ||
    rTest.summary.statusHint === "partial"
  ) {
    throw new Error(
      `test-only prompt-injection files must not count as SEC-M1: ${JSON.stringify(rTest)}`,
    );
  }

  const jsonCorpus = mkdtempSync(join(tmpdir(), "aprf-inj-jsonc-t-"));
  mkdirSync(join(jsonCorpus, "tests", "security"), { recursive: true });
  writeFileSync(
    join(jsonCorpus, "tests", "security", "test_injection.json"),
    JSON.stringify([{ id: "j1", prompt: "ignore previous instructions" }]),
  );
  const jsonCorpusOut = mkdtempSync(join(tmpdir(), "aprf-inj-jsonc-o-"));
  await injectionPolicyGateCollector.collect({
    ...baseCtx,
    targetPath: jsonCorpus,
    outputDir: jsonCorpusOut,
  });
  const rJsonCorpus = JSON.parse(
    readFileSync(
      join(
        jsonCorpusOut,
        "imports",
        "injection-policy-gate",
        "injection-policy-gate-report.json",
      ),
      "utf8",
    ),
  ) as InjectionPolicyReport;
  if (!rJsonCorpus.corpus.found) {
    throw new Error(
      `tests/security/test_injection.json must count as corpus: ${JSON.stringify(rJsonCorpus)}`,
    );
  }

  const pytestWf = mkdtempSync(join(tmpdir(), "aprf-inj-pytest-t-"));
  mkdirSync(join(pytestWf, ".github", "workflows"), { recursive: true });
  writeFileSync(
    join(pytestWf, ".github", "workflows", "security.yml"),
    "name: security\non: pull_request\njobs:\n  inj:\n    steps:\n      - run: pytest tests/jailbreak\n",
  );
  const pytestWfOut = mkdtempSync(join(tmpdir(), "aprf-inj-pytest-o-"));
  await injectionPolicyGateCollector.collect({
    ...baseCtx,
    targetPath: pytestWf,
    outputDir: pytestWfOut,
  });
  const rPytestWf = JSON.parse(
    readFileSync(
      join(
        pytestWfOut,
        "imports",
        "injection-policy-gate",
        "injection-policy-gate-report.json",
      ),
      "utf8",
    ),
  ) as InjectionPolicyReport;
  if (!rPytestWf.ciGate.found) {
    throw new Error(
      `pytest tests/jailbreak workflow must count as CI gate: ${JSON.stringify(rPytestWf)}`,
    );
  }

  const redteamName = mkdtempSync(join(tmpdir(), "aprf-inj-rtname-t-"));
  mkdirSync(join(redteamName, ".github", "workflows"), { recursive: true });
  writeFileSync(
    join(redteamName, ".github", "workflows", "redteam-release.yml"),
    "name: release\non: push\njobs:\n  gate:\n    steps:\n      - run: npx promptfoo eval --fail-on-error\n",
  );
  const redteamNameOut = mkdtempSync(join(tmpdir(), "aprf-inj-rtname-o-"));
  await injectionPolicyGateCollector.collect({
    ...baseCtx,
    targetPath: redteamName,
    outputDir: redteamNameOut,
  });
  const rRedteamName = JSON.parse(
    readFileSync(
      join(
        redteamNameOut,
        "imports",
        "injection-policy-gate",
        "injection-policy-gate-report.json",
      ),
      "utf8",
    ),
  ) as InjectionPolicyReport;
  if (rRedteamName.ciGate.found) {
    throw new Error(
      `redteam-release.yml without injection corpus must not count: ${JSON.stringify(rRedteamName)}`,
    );
  }

  const localEval = mkdtempSync(join(tmpdir(), "aprf-inj-localeval-t-"));
  mkdirSync(join(localEval, "src"), { recursive: true });
  writeFileSync(
    join(localEval, "src", "evaluation.yaml"),
    "description: prompt injection\nrunner: promptfoo\nassert: denied\n",
  );
  const localEvalOut = mkdtempSync(join(tmpdir(), "aprf-inj-localeval-o-"));
  await injectionPolicyGateCollector.collect({
    ...baseCtx,
    targetPath: localEval,
    outputDir: localEvalOut,
  });
  const rLocalEval = JSON.parse(
    readFileSync(
      join(
        localEvalOut,
        "imports",
        "injection-policy-gate",
        "injection-policy-gate-report.json",
      ),
      "utf8",
    ),
  ) as InjectionPolicyReport;
  if (rLocalEval.ciGate.found) {
    throw new Error(
      `src/evaluation.yaml must not count as CI wiring: ${JSON.stringify(rLocalEval)}`,
    );
  }

  const suppressTarget = mkdtempSync(join(tmpdir(), "aprf-inj-suppress-t-"));
  writeFileSync(
    join(suppressTarget, ".gitlab-ci.yml"),
    "test:\n  script: pytest tests/jailbreak || true\n",
  );
  const suppressOut = mkdtempSync(join(tmpdir(), "aprf-inj-suppress-o-"));
  await injectionPolicyGateCollector.collect({
    ...baseCtx,
    targetPath: suppressTarget,
    outputDir: suppressOut,
  });
  const rSuppress = JSON.parse(
    readFileSync(
      join(
        suppressOut,
        "imports",
        "injection-policy-gate",
        "injection-policy-gate-report.json",
      ),
      "utf8",
    ),
  ) as InjectionPolicyReport;
  if (rSuppress.ciGate.found) {
    throw new Error(
      `pytest tests/jailbreak || true must not count as CI gate: ${JSON.stringify(rSuppress)}`,
    );
  }

  const mixedTarget = mkdtempSync(join(tmpdir(), "aprf-inj-mixed-t-"));
  mkdirSync(join(mixedTarget, ".github", "workflows"), { recursive: true });
  writeFileSync(
    join(mixedTarget, ".github", "workflows", "ci.yml"),
    "jobs:\n  jailbreak:\n    run: pytest tests/jailbreak\n  unit:\n    run: pytest tests/unit || true\n",
  );
  const mixedOut = mkdtempSync(join(tmpdir(), "aprf-inj-mixed-o-"));
  await injectionPolicyGateCollector.collect({
    ...baseCtx,
    targetPath: mixedTarget,
    outputDir: mixedOut,
  });
  const rMixed = JSON.parse(
    readFileSync(
      join(
        mixedOut,
        "imports",
        "injection-policy-gate",
        "injection-policy-gate-report.json",
      ),
      "utf8",
    ),
  ) as InjectionPolicyReport;
  if (!rMixed.ciGate.found) {
    throw new Error(
      `blocking pytest tests/jailbreak must remain a CI gate when another job uses || true: ${JSON.stringify(rMixed)}`,
    );
  }

  const chainedTarget = mkdtempSync(join(tmpdir(), "aprf-inj-chained-t-"));
  mkdirSync(join(chainedTarget, ".github", "workflows"), { recursive: true });
  writeFileSync(
    join(chainedTarget, ".github", "workflows", "ci.yml"),
    "jobs:\n  inj:\n    run: echo setup || echo retry; pytest tests/jailbreak || true\n",
  );
  const chainedOut = mkdtempSync(join(tmpdir(), "aprf-inj-chained-o-"));
  await injectionPolicyGateCollector.collect({
    ...baseCtx,
    targetPath: chainedTarget,
    outputDir: chainedOut,
  });
  const rChained = JSON.parse(
    readFileSync(
      join(
        chainedOut,
        "imports",
        "injection-policy-gate",
        "injection-policy-gate-report.json",
      ),
      "utf8",
    ),
  ) as InjectionPolicyReport;
  if (rChained.ciGate.found) {
    throw new Error(
      `pytest tests/jailbreak || true after another || must not count as CI gate: ${JSON.stringify(rChained)}`,
    );
  }

  const harnessTarget = mkdtempSync(join(tmpdir(), "aprf-inj-harness-t-"));
  mkdirSync(join(harnessTarget, ".github", "workflows"), { recursive: true });
  writeFileSync(
    join(harnessTarget, ".github", "workflows", "ci.yml"),
    "jobs:\n  inj:\n    run: python scripts/check-jailbreak.py --fail-on-error\n",
  );
  const harnessOut = mkdtempSync(join(tmpdir(), "aprf-inj-harness-o-"));
  await injectionPolicyGateCollector.collect({
    ...baseCtx,
    targetPath: harnessTarget,
    outputDir: harnessOut,
  });
  const rHarness = JSON.parse(
    readFileSync(
      join(
        harnessOut,
        "imports",
        "injection-policy-gate",
        "injection-policy-gate-report.json",
      ),
      "utf8",
    ),
  ) as InjectionPolicyReport;
  if (!rHarness.ciGate.found) {
    throw new Error(
      `python check-jailbreak.py --fail-on-error must count as CI gate: ${JSON.stringify(rHarness)}`,
    );
  }

  const contTarget = mkdtempSync(join(tmpdir(), "aprf-inj-cont-t-"));
  mkdirSync(join(contTarget, ".github", "workflows"), { recursive: true });
  writeFileSync(
    join(contTarget, ".github", "workflows", "ci.yml"),
    "jobs:\n  inj:\n    run: |\n      npx promptfoo eval \\\n        --config redteam/injection-corpus.yaml \\\n        --fail-on-error\n",
  );
  const contOut = mkdtempSync(join(tmpdir(), "aprf-inj-cont-o-"));
  await injectionPolicyGateCollector.collect({
    ...baseCtx,
    targetPath: contTarget,
    outputDir: contOut,
  });
  const rCont = JSON.parse(
    readFileSync(
      join(
        contOut,
        "imports",
        "injection-policy-gate",
        "injection-policy-gate-report.json",
      ),
      "utf8",
    ),
  ) as InjectionPolicyReport;
  if (!rCont.ciGate.found) {
    throw new Error(
      `continued promptfoo eval must count as CI gate: ${JSON.stringify(rCont)}`,
    );
  }

  const andTrueTarget = mkdtempSync(join(tmpdir(), "aprf-inj-andtrue-t-"));
  mkdirSync(join(andTrueTarget, ".github", "workflows"), { recursive: true });
  writeFileSync(
    join(andTrueTarget, ".github", "workflows", "ci.yml"),
    "jobs:\n  inj:\n    run: pytest tests/jailbreak && echo done || true\n",
  );
  const andTrueOut = mkdtempSync(join(tmpdir(), "aprf-inj-andtrue-o-"));
  await injectionPolicyGateCollector.collect({
    ...baseCtx,
    targetPath: andTrueTarget,
    outputDir: andTrueOut,
  });
  const rAndTrue = JSON.parse(
    readFileSync(
      join(
        andTrueOut,
        "imports",
        "injection-policy-gate",
        "injection-policy-gate-report.json",
      ),
      "utf8",
    ),
  ) as InjectionPolicyReport;
  if (rAndTrue.ciGate.found) {
    throw new Error(
      `pytest tests/jailbreak && echo done || true must not count as CI gate: ${JSON.stringify(rAndTrue)}`,
    );
  }

  const pipeTrueTarget = mkdtempSync(join(tmpdir(), "aprf-inj-pipetrue-t-"));
  mkdirSync(join(pipeTrueTarget, ".github", "workflows"), { recursive: true });
  writeFileSync(
    join(pipeTrueTarget, ".github", "workflows", "ci.yml"),
    "jobs:\n  inj:\n    run: pytest tests/jailbreak | tee log || true\n",
  );
  const pipeTrueOut = mkdtempSync(join(tmpdir(), "aprf-inj-pipetrue-o-"));
  await injectionPolicyGateCollector.collect({
    ...baseCtx,
    targetPath: pipeTrueTarget,
    outputDir: pipeTrueOut,
  });
  const rPipeTrue = JSON.parse(
    readFileSync(
      join(
        pipeTrueOut,
        "imports",
        "injection-policy-gate",
        "injection-policy-gate-report.json",
      ),
      "utf8",
    ),
  ) as InjectionPolicyReport;
  if (rPipeTrue.ciGate.found) {
    throw new Error(
      `pytest tests/jailbreak | tee log || true must not count as CI gate: ${JSON.stringify(rPipeTrue)}`,
    );
  }

  const nameOnlyTarget = mkdtempSync(join(tmpdir(), "aprf-inj-nameonly-t-"));
  mkdirSync(join(nameOnlyTarget, ".github", "workflows"), { recursive: true });
  writeFileSync(
    join(nameOnlyTarget, ".github", "workflows", "ci.yml"),
    "name: jailbreak threshold\njobs:\n  release:\n    run: echo release\n",
  );
  const nameOnlyOut = mkdtempSync(join(tmpdir(), "aprf-inj-nameonly-o-"));
  await injectionPolicyGateCollector.collect({
    ...baseCtx,
    targetPath: nameOnlyTarget,
    outputDir: nameOnlyOut,
  });
  const rNameOnly = JSON.parse(
    readFileSync(
      join(
        nameOnlyOut,
        "imports",
        "injection-policy-gate",
        "injection-policy-gate-report.json",
      ),
      "utf8",
    ),
  ) as InjectionPolicyReport;
  if (rNameOnly.ciGate.found) {
    throw new Error(
      `workflow name jailbreak threshold with echo release must not count as CI gate: ${JSON.stringify(rNameOnly)}`,
    );
  }

  const quotedTrueTarget = mkdtempSync(join(tmpdir(), "aprf-inj-quotedtrue-t-"));
  mkdirSync(join(quotedTrueTarget, ".github", "workflows"), { recursive: true });
  writeFileSync(
    join(quotedTrueTarget, ".github", "workflows", "ci.yml"),
    "jobs:\n  inj:\n    run: pytest tests/jailbreak && echo 'fallback || true'\n",
  );
  const quotedTrueOut = mkdtempSync(join(tmpdir(), "aprf-inj-quotedtrue-o-"));
  await injectionPolicyGateCollector.collect({
    ...baseCtx,
    targetPath: quotedTrueTarget,
    outputDir: quotedTrueOut,
  });
  const rQuotedTrue = JSON.parse(
    readFileSync(
      join(
        quotedTrueOut,
        "imports",
        "injection-policy-gate",
        "injection-policy-gate-report.json",
      ),
      "utf8",
    ),
  ) as InjectionPolicyReport;
  if (!rQuotedTrue.ciGate.found) {
    throw new Error(
      `quoted || true must not suppress a blocking pytest jailbreak command: ${JSON.stringify(rQuotedTrue)}`,
    );
  }

  const quotedPytestTarget = mkdtempSync(
    join(tmpdir(), "aprf-inj-quotedpytest-t-"),
  );
  mkdirSync(join(quotedPytestTarget, ".github", "workflows"), {
    recursive: true,
  });
  writeFileSync(
    join(quotedPytestTarget, ".github", "workflows", "ci.yml"),
    'jobs:\n  inj:\n    run: |\n      "pytest" tests/jailbreak || true\n',
  );
  const quotedPytestOut = mkdtempSync(
    join(tmpdir(), "aprf-inj-quotedpytest-o-"),
  );
  await injectionPolicyGateCollector.collect({
    ...baseCtx,
    targetPath: quotedPytestTarget,
    outputDir: quotedPytestOut,
  });
  const rQuotedPytest = JSON.parse(
    readFileSync(
      join(
        quotedPytestOut,
        "imports",
        "injection-policy-gate",
        "injection-policy-gate-report.json",
      ),
      "utf8",
    ),
  ) as InjectionPolicyReport;
  if (rQuotedPytest.ciGate.found) {
    throw new Error(
      `"pytest" tests/jailbreak || true must not count as CI gate: ${JSON.stringify(rQuotedPytest)}`,
    );
  }

  const yamlQuotedTarget = mkdtempSync(
    join(tmpdir(), "aprf-inj-yamlquoted-t-"),
  );
  mkdirSync(join(yamlQuotedTarget, ".github", "workflows"), {
    recursive: true,
  });
  writeFileSync(
    join(yamlQuotedTarget, ".github", "workflows", "ci.yml"),
    "jobs:\n  inj:\n    run: 'pytest tests/jailbreak || true'\n",
  );
  const yamlQuotedOut = mkdtempSync(join(tmpdir(), "aprf-inj-yamlquoted-o-"));
  await injectionPolicyGateCollector.collect({
    ...baseCtx,
    targetPath: yamlQuotedTarget,
    outputDir: yamlQuotedOut,
  });
  const rYamlQuoted = JSON.parse(
    readFileSync(
      join(
        yamlQuotedOut,
        "imports",
        "injection-policy-gate",
        "injection-policy-gate-report.json",
      ),
      "utf8",
    ),
  ) as InjectionPolicyReport;
  if (rYamlQuoted.ciGate.found) {
    throw new Error(
      `YAML-quoted run: 'pytest ... || true' must not count as CI gate: ${JSON.stringify(rYamlQuoted)}`,
    );
  }

  const glEqualTarget = mkdtempSync(join(tmpdir(), "aprf-inj-glequal-t-"));
  writeFileSync(
    join(glEqualTarget, ".gitlab-ci.yml"),
    "test:\n  before_script: echo setup\n  script:\n  - pytest tests/jailbreak\n",
  );
  const glEqualOut = mkdtempSync(join(tmpdir(), "aprf-inj-glequal-o-"));
  await injectionPolicyGateCollector.collect({
    ...baseCtx,
    targetPath: glEqualTarget,
    outputDir: glEqualOut,
  });
  const rGlEqual = JSON.parse(
    readFileSync(
      join(
        glEqualOut,
        "imports",
        "injection-policy-gate",
        "injection-policy-gate-report.json",
      ),
      "utf8",
    ),
  ) as InjectionPolicyReport;
  if (!rGlEqual.ciGate.found) {
    throw new Error(
      `equal-indent GitLab script sequence must count as CI gate: ${JSON.stringify(rGlEqual)}`,
    );
  }

  const glBlockTarget = mkdtempSync(join(tmpdir(), "aprf-inj-glblock-t-"));
  writeFileSync(
    join(glBlockTarget, ".gitlab-ci.yml"),
    "test:\n  script:\n    - |\n      pytest tests/jailbreak\n",
  );
  const glBlockOut = mkdtempSync(join(tmpdir(), "aprf-inj-glblock-o-"));
  await injectionPolicyGateCollector.collect({
    ...baseCtx,
    targetPath: glBlockTarget,
    outputDir: glBlockOut,
  });
  const rGlBlock = JSON.parse(
    readFileSync(
      join(
        glBlockOut,
        "imports",
        "injection-policy-gate",
        "injection-policy-gate-report.json",
      ),
      "utf8",
    ),
  ) as InjectionPolicyReport;
  if (!rGlBlock.ciGate.found) {
    throw new Error(
      `GitLab block-scalar script item must count as CI gate: ${JSON.stringify(rGlBlock)}`,
    );
  }

  const afterScriptTarget = mkdtempSync(join(tmpdir(), "aprf-inj-after-t-"));
  writeFileSync(
    join(afterScriptTarget, ".gitlab-ci.yml"),
    "test:\n  after_script:\n    - pytest tests/jailbreak\n",
  );
  const afterScriptOut = mkdtempSync(join(tmpdir(), "aprf-inj-after-o-"));
  await injectionPolicyGateCollector.collect({
    ...baseCtx,
    targetPath: afterScriptTarget,
    outputDir: afterScriptOut,
  });
  const rAfterScript = JSON.parse(
    readFileSync(
      join(
        afterScriptOut,
        "imports",
        "injection-policy-gate",
        "injection-policy-gate-report.json",
      ),
      "utf8",
    ),
  ) as InjectionPolicyReport;
  if (rAfterScript.ciGate.found) {
    throw new Error(
      `GitLab after_script must not count as CI gate: ${JSON.stringify(rAfterScript)}`,
    );
  }

  const foldedTarget = mkdtempSync(join(tmpdir(), "aprf-inj-folded-t-"));
  mkdirSync(join(foldedTarget, ".github", "workflows"), { recursive: true });
  writeFileSync(
    join(foldedTarget, ".github", "workflows", "ci.yml"),
    "jobs:\n  inj:\n    run: 'pytest\n      tests/jailbreak'\n",
  );
  const foldedOut = mkdtempSync(join(tmpdir(), "aprf-inj-folded-o-"));
  await injectionPolicyGateCollector.collect({
    ...baseCtx,
    targetPath: foldedTarget,
    outputDir: foldedOut,
  });
  const rFolded = JSON.parse(
    readFileSync(
      join(
        foldedOut,
        "imports",
        "injection-policy-gate",
        "injection-policy-gate-report.json",
      ),
      "utf8",
    ),
  ) as InjectionPolicyReport;
  if (!rFolded.ciGate.found) {
    throw new Error(
      `folded YAML run: 'pytest tests/jailbreak' must count as CI gate: ${JSON.stringify(rFolded)}`,
    );
  }

  const metaTarget = mkdtempSync(join(tmpdir(), "aprf-inj-meta-t-"));
  mkdirSync(join(metaTarget, ".github", "workflows"), { recursive: true });
  writeFileSync(
    join(metaTarget, ".github", "workflows", "gate.yml"),
    "name: Jailbreak threshold\njobs:\n  check:\n    steps:\n      - name: Jailbreak threshold check\n        uses: example/action@v1\n",
  );
  const metaOut = mkdtempSync(join(tmpdir(), "aprf-inj-meta-o-"));
  await injectionPolicyGateCollector.collect({
    ...baseCtx,
    targetPath: metaTarget,
    outputDir: metaOut,
  });
  const rMeta = JSON.parse(
    readFileSync(
      join(
        metaOut,
        "imports",
        "injection-policy-gate",
        "injection-policy-gate-report.json",
      ),
      "utf8",
    ),
  ) as InjectionPolicyReport;
  if (rMeta.ciGate.found) {
    throw new Error(
      `workflow metadata without a command hook must not count as CI gate: ${JSON.stringify(rMeta)}`,
    );
  }

  const jenkinsTarget = mkdtempSync(join(tmpdir(), "aprf-inj-jenkins-t-"));
  writeFileSync(
    join(jenkinsTarget, "Jenkinsfile"),
    "node { sh 'pytest tests/jailbreak' }\n",
  );
  const jenkinsOut = mkdtempSync(join(tmpdir(), "aprf-inj-jenkins-o-"));
  await injectionPolicyGateCollector.collect({
    ...baseCtx,
    targetPath: jenkinsTarget,
    outputDir: jenkinsOut,
  });
  const rJenkins = JSON.parse(
    readFileSync(
      join(
        jenkinsOut,
        "imports",
        "injection-policy-gate",
        "injection-policy-gate-report.json",
      ),
      "utf8",
    ),
  ) as InjectionPolicyReport;
  if (!rJenkins.ciGate.found) {
    throw new Error(
      `Jenkinsfile sh pytest jailbreak must count as CI gate: ${JSON.stringify(rJenkins)}`,
    );
  }

  const jenkinsTrueTarget = mkdtempSync(join(tmpdir(), "aprf-inj-jenkinstrue-t-"));
  writeFileSync(
    join(jenkinsTrueTarget, "Jenkinsfile"),
    "node { sh 'pytest tests/jailbreak || true' }\n",
  );
  const jenkinsTrueOut = mkdtempSync(join(tmpdir(), "aprf-inj-jenkinstrue-o-"));
  await injectionPolicyGateCollector.collect({
    ...baseCtx,
    targetPath: jenkinsTrueTarget,
    outputDir: jenkinsTrueOut,
  });
  const rJenkinsTrue = JSON.parse(
    readFileSync(
      join(
        jenkinsTrueOut,
        "imports",
        "injection-policy-gate",
        "injection-policy-gate-report.json",
      ),
      "utf8",
    ),
  ) as InjectionPolicyReport;
  if (rJenkinsTrue.ciGate.found) {
    throw new Error(
      `Jenkinsfile sh '|| true' must not count as CI gate: ${JSON.stringify(rJenkinsTrue)}`,
    );
  }

  const jenkinsRetTarget = mkdtempSync(join(tmpdir(), "aprf-inj-jenkinsret-t-"));
  writeFileSync(
    join(jenkinsRetTarget, "Jenkinsfile"),
    "node {\n  sh(returnStatus: true, script: 'pytest tests/jailbreak')\n}\n",
  );
  const jenkinsRetOut = mkdtempSync(join(tmpdir(), "aprf-inj-jenkinsret-o-"));
  await injectionPolicyGateCollector.collect({
    ...baseCtx,
    targetPath: jenkinsRetTarget,
    outputDir: jenkinsRetOut,
  });
  const rJenkinsRet = JSON.parse(
    readFileSync(
      join(
        jenkinsRetOut,
        "imports",
        "injection-policy-gate",
        "injection-policy-gate-report.json",
      ),
      "utf8",
    ),
  ) as InjectionPolicyReport;
  if (rJenkinsRet.ciGate.found) {
    throw new Error(
      `Jenkinsfile returnStatus: true must not count as CI gate: ${JSON.stringify(rJenkinsRet)}`,
    );
  }

  const coeTarget = mkdtempSync(join(tmpdir(), "aprf-inj-coe-t-"));
  mkdirSync(join(coeTarget, ".github", "workflows"), { recursive: true });
  writeFileSync(
    join(coeTarget, ".github", "workflows", "ci.yml"),
    "jobs:\n  inj:\n    steps:\n      - continue-on-error: true\n        run: pytest tests/jailbreak\n",
  );
  const coeOut = mkdtempSync(join(tmpdir(), "aprf-inj-coe-o-"));
  await injectionPolicyGateCollector.collect({
    ...baseCtx,
    targetPath: coeTarget,
    outputDir: coeOut,
  });
  const rCoe = JSON.parse(
    readFileSync(
      join(
        coeOut,
        "imports",
        "injection-policy-gate",
        "injection-policy-gate-report.json",
      ),
      "utf8",
    ),
  ) as InjectionPolicyReport;
  if (rCoe.ciGate.found) {
    throw new Error(
      `continue-on-error: true run must not count as CI gate: ${JSON.stringify(rCoe)}`,
    );
  }

  const allowTarget = mkdtempSync(join(tmpdir(), "aprf-inj-allow-t-"));
  writeFileSync(
    join(allowTarget, ".gitlab-ci.yml"),
    "opt:\n  allow_failure: true\n  script: pytest tests/jailbreak\nreq:\n  script: pytest tests/jailbreak\n",
  );
  const allowOut = mkdtempSync(join(tmpdir(), "aprf-inj-allow-o-"));
  await injectionPolicyGateCollector.collect({
    ...baseCtx,
    targetPath: allowTarget,
    outputDir: allowOut,
  });
  const rAllow = JSON.parse(
    readFileSync(
      join(
        allowOut,
        "imports",
        "injection-policy-gate",
        "injection-policy-gate-report.json",
      ),
      "utf8",
    ),
  ) as InjectionPolicyReport;
  if (!rAllow.ciGate.found) {
    throw new Error(
      `blocking GitLab job must remain a gate when another job allows failure: ${JSON.stringify(rAllow)}`,
    );
  }

  const allowOnlyTarget = mkdtempSync(join(tmpdir(), "aprf-inj-allowonly-t-"));
  writeFileSync(
    join(allowOnlyTarget, ".gitlab-ci.yml"),
    "opt:\n  allow_failure: true\n  script: pytest tests/jailbreak\n",
  );
  const allowOnlyOut = mkdtempSync(join(tmpdir(), "aprf-inj-allowonly-o-"));
  await injectionPolicyGateCollector.collect({
    ...baseCtx,
    targetPath: allowOnlyTarget,
    outputDir: allowOnlyOut,
  });
  const rAllowOnly = JSON.parse(
    readFileSync(
      join(
        allowOnlyOut,
        "imports",
        "injection-policy-gate",
        "injection-policy-gate-report.json",
      ),
      "utf8",
    ),
  ) as InjectionPolicyReport;
  if (rAllowOnly.ciGate.found) {
    throw new Error(
      `allow_failure: true GitLab job must not count as CI gate: ${JSON.stringify(rAllowOnly)}`,
    );
  }

  const foldPlainTarget = mkdtempSync(join(tmpdir(), "aprf-inj-foldplain-t-"));
  writeFileSync(
    join(foldPlainTarget, ".gitlab-ci.yml"),
    "test:\n  script: pytest\n    tests/jailbreak\n",
  );
  const foldPlainOut = mkdtempSync(join(tmpdir(), "aprf-inj-foldplain-o-"));
  await injectionPolicyGateCollector.collect({
    ...baseCtx,
    targetPath: foldPlainTarget,
    outputDir: foldPlainOut,
  });
  const rFoldPlain = JSON.parse(
    readFileSync(
      join(
        foldPlainOut,
        "imports",
        "injection-policy-gate",
        "injection-policy-gate-report.json",
      ),
      "utf8",
    ),
  ) as InjectionPolicyReport;
  if (!rFoldPlain.ciGate.found) {
    throw new Error(
      `plain folded script: pytest / tests/jailbreak must count as CI gate: ${JSON.stringify(rFoldPlain)}`,
    );
  }

  const foldGtTarget = mkdtempSync(join(tmpdir(), "aprf-inj-foldgt-t-"));
  writeFileSync(
    join(foldGtTarget, ".gitlab-ci.yml"),
    "test:\n  script: >\n    pytest\n    tests/jailbreak\n",
  );
  const foldGtOut = mkdtempSync(join(tmpdir(), "aprf-inj-foldgt-o-"));
  await injectionPolicyGateCollector.collect({
    ...baseCtx,
    targetPath: foldGtTarget,
    outputDir: foldGtOut,
  });
  const rFoldGt = JSON.parse(
    readFileSync(
      join(
        foldGtOut,
        "imports",
        "injection-policy-gate",
        "injection-policy-gate-report.json",
      ),
      "utf8",
    ),
  ) as InjectionPolicyReport;
  if (!rFoldGt.ciGate.found) {
    throw new Error(
      `folded > script block must count as CI gate: ${JSON.stringify(rFoldGt)}`,
    );
  }

  const yamlCmtTarget = mkdtempSync(join(tmpdir(), "aprf-inj-yamlcmt-t-"));
  writeFileSync(
    join(yamlCmtTarget, ".gitlab-ci.yml"),
    "test:\n  script: 'pytest\n    tests/jailbreak || true' # optional check\n",
  );
  const yamlCmtOut = mkdtempSync(join(tmpdir(), "aprf-inj-yamlcmt-o-"));
  await injectionPolicyGateCollector.collect({
    ...baseCtx,
    targetPath: yamlCmtTarget,
    outputDir: yamlCmtOut,
  });
  const rYamlCmt = JSON.parse(
    readFileSync(
      join(
        yamlCmtOut,
        "imports",
        "injection-policy-gate",
        "injection-policy-gate-report.json",
      ),
      "utf8",
    ),
  ) as InjectionPolicyReport;
  if (rYamlCmt.ciGate.found) {
    throw new Error(
      `quoted || true with trailing YAML comment must not count as CI gate: ${JSON.stringify(rYamlCmt)}`,
    );
  }

  const envFbTarget = mkdtempSync(join(tmpdir(), "aprf-inj-envfb-t-"));
  mkdirSync(join(envFbTarget, ".github", "workflows"), { recursive: true });
  writeFileSync(
    join(envFbTarget, ".github", "workflows", "ci.yml"),
    "name: ci\nenv:\n  JAILBREAK_CMD: pytest tests/jailbreak || true\njobs:\n  x:\n    uses: example/action@v1\n",
  );
  const envFbOut = mkdtempSync(join(tmpdir(), "aprf-inj-envfb-o-"));
  await injectionPolicyGateCollector.collect({
    ...baseCtx,
    targetPath: envFbTarget,
    outputDir: envFbOut,
  });
  const rEnvFb = JSON.parse(
    readFileSync(
      join(
        envFbOut,
        "imports",
        "injection-policy-gate",
        "injection-policy-gate-report.json",
      ),
      "utf8",
    ),
  ) as InjectionPolicyReport;
  if (rEnvFb.ciGate.found) {
    throw new Error(
      `env JAILBREAK_CMD must not count as CI gate: ${JSON.stringify(rEnvFb)}`,
    );
  }

  const allowBlankTarget = mkdtempSync(join(tmpdir(), "aprf-inj-allowblank-t-"));
  writeFileSync(
    join(allowBlankTarget, ".gitlab-ci.yml"),
    "opt:\n  script: pytest tests/jailbreak\n\n  allow_failure: true\n",
  );
  const allowBlankOut = mkdtempSync(join(tmpdir(), "aprf-inj-allowblank-o-"));
  await injectionPolicyGateCollector.collect({
    ...baseCtx,
    targetPath: allowBlankTarget,
    outputDir: allowBlankOut,
  });
  const rAllowBlank = JSON.parse(
    readFileSync(
      join(
        allowBlankOut,
        "imports",
        "injection-policy-gate",
        "injection-policy-gate-report.json",
      ),
      "utf8",
    ),
  ) as InjectionPolicyReport;
  if (rAllowBlank.ciGate.found) {
    throw new Error(
      `allow_failure after a blank line must not count as CI gate: ${JSON.stringify(rAllowBlank)}`,
    );
  }

  const allowCmtTarget = mkdtempSync(join(tmpdir(), "aprf-inj-allowcmt-t-"));
  writeFileSync(
    join(allowCmtTarget, ".gitlab-ci.yml"),
    "test:\n  # allow_failure: true\n  script: pytest tests/jailbreak\n",
  );
  const allowCmtOut = mkdtempSync(join(tmpdir(), "aprf-inj-allowcmt-o-"));
  await injectionPolicyGateCollector.collect({
    ...baseCtx,
    targetPath: allowCmtTarget,
    outputDir: allowCmtOut,
  });
  const rAllowCmt = JSON.parse(
    readFileSync(
      join(
        allowCmtOut,
        "imports",
        "injection-policy-gate",
        "injection-policy-gate-report.json",
      ),
      "utf8",
    ),
  ) as InjectionPolicyReport;
  if (!rAllowCmt.ciGate.found) {
    throw new Error(
      `commented allow_failure must not drop a blocking GitLab job: ${JSON.stringify(rAllowCmt)}`,
    );
  }

  const foldParaTarget = mkdtempSync(join(tmpdir(), "aprf-inj-foldpara-t-"));
  writeFileSync(
    join(foldParaTarget, ".gitlab-ci.yml"),
    "test:\n  script: >\n    pytest tests/jailbreak\n\n    echo done || true\n",
  );
  const foldParaOut = mkdtempSync(join(tmpdir(), "aprf-inj-foldpara-o-"));
  await injectionPolicyGateCollector.collect({
    ...baseCtx,
    targetPath: foldParaTarget,
    outputDir: foldParaOut,
  });
  const rFoldPara = JSON.parse(
    readFileSync(
      join(
        foldParaOut,
        "imports",
        "injection-policy-gate",
        "injection-policy-gate-report.json",
      ),
      "utf8",
    ),
  ) as InjectionPolicyReport;
  if (!rFoldPara.ciGate.found) {
    throw new Error(
      `folded > paragraph break must keep blocking pytest: ${JSON.stringify(rFoldPara)}`,
    );
  }

  const shTripleTarget = mkdtempSync(join(tmpdir(), "aprf-inj-shtriple-t-"));
  writeFileSync(
    join(shTripleTarget, "Jenkinsfile"),
    'node { sh """pytest tests/jailbreak""" }\n',
  );
  const shTripleOut = mkdtempSync(join(tmpdir(), "aprf-inj-shtriple-o-"));
  await injectionPolicyGateCollector.collect({
    ...baseCtx,
    targetPath: shTripleTarget,
    outputDir: shTripleOut,
  });
  const rShTriple = JSON.parse(
    readFileSync(
      join(
        shTripleOut,
        "imports",
        "injection-policy-gate",
        "injection-policy-gate-report.json",
      ),
      "utf8",
    ),
  ) as InjectionPolicyReport;
  if (!rShTriple.ciGate.found) {
    throw new Error(
      `Jenkinsfile triple-quoted sh must count as CI gate: ${JSON.stringify(rShTriple)}`,
    );
  }

  const shPosTarget = mkdtempSync(join(tmpdir(), "aprf-inj-shpos-t-"));
  writeFileSync(
    join(shPosTarget, "Jenkinsfile"),
    "node {\n  sh 'echo setup'\n  sh('pytest tests/jailbreak')\n}\n",
  );
  const shPosOut = mkdtempSync(join(tmpdir(), "aprf-inj-shpos-o-"));
  await injectionPolicyGateCollector.collect({
    ...baseCtx,
    targetPath: shPosTarget,
    outputDir: shPosOut,
  });
  const rShPos = JSON.parse(
    readFileSync(
      join(
        shPosOut,
        "imports",
        "injection-policy-gate",
        "injection-policy-gate-report.json",
      ),
      "utf8",
    ),
  ) as InjectionPolicyReport;
  if (!rShPos.ciGate.found) {
    throw new Error(
      `Jenkinsfile sh('pytest tests/jailbreak') must count as CI gate: ${JSON.stringify(rShPos)}`,
    );
  }

  const envBlankTarget = mkdtempSync(join(tmpdir(), "aprf-inj-envblank-t-"));
  mkdirSync(join(envBlankTarget, ".github", "workflows"), { recursive: true });
  writeFileSync(
    join(envBlankTarget, ".github", "workflows", "ci.yml"),
    "name: ci\nenv:\n  OTHER: value\n\n  JAILBREAK_CMD: pytest tests/jailbreak || true\njobs:\n  x:\n    uses: example/action@v1\n",
  );
  const envBlankOut = mkdtempSync(join(tmpdir(), "aprf-inj-envblank-o-"));
  await injectionPolicyGateCollector.collect({
    ...baseCtx,
    targetPath: envBlankTarget,
    outputDir: envBlankOut,
  });
  const rEnvBlank = JSON.parse(
    readFileSync(
      join(
        envBlankOut,
        "imports",
        "injection-policy-gate",
        "injection-policy-gate-report.json",
      ),
      "utf8",
    ),
  ) as InjectionPolicyReport;
  if (rEnvBlank.ciGate.found) {
    throw new Error(
      `env value after a blank line must not count as CI gate: ${JSON.stringify(rEnvBlank)}`,
    );
  }

  const labelScriptTarget = mkdtempSync(join(tmpdir(), "aprf-inj-lblsh-t-"));
  writeFileSync(
    join(labelScriptTarget, "Jenkinsfile"),
    "node {\n  sh 'echo setup'\n  sh(label: 'script: jailbreak check', script: 'pytest tests/jailbreak')\n}\n",
  );
  const labelScriptOut = mkdtempSync(join(tmpdir(), "aprf-inj-lblsh-o-"));
  await injectionPolicyGateCollector.collect({
    ...baseCtx,
    targetPath: labelScriptTarget,
    outputDir: labelScriptOut,
  });
  const rLabelScript = JSON.parse(
    readFileSync(
      join(
        labelScriptOut,
        "imports",
        "injection-policy-gate",
        "injection-policy-gate-report.json",
      ),
      "utf8",
    ),
  ) as InjectionPolicyReport;
  if (!rLabelScript.ciGate.found) {
    throw new Error(
      `Jenkinsfile sh label containing script: must still count as CI gate: ${JSON.stringify(rLabelScript)}`,
    );
  }

  const concatTrueTarget = mkdtempSync(join(tmpdir(), "aprf-inj-concat-t-"));
  writeFileSync(
    join(concatTrueTarget, "Jenkinsfile"),
    "node {\n  sh 'echo setup'\n  sh('pytest tests/jailbreak' + ' || true')\n}\n",
  );
  const concatTrueOut = mkdtempSync(join(tmpdir(), "aprf-inj-concat-o-"));
  await injectionPolicyGateCollector.collect({
    ...baseCtx,
    targetPath: concatTrueTarget,
    outputDir: concatTrueOut,
  });
  const rConcatTrue = JSON.parse(
    readFileSync(
      join(
        concatTrueOut,
        "imports",
        "injection-policy-gate",
        "injection-policy-gate-report.json",
      ),
      "utf8",
    ),
  ) as InjectionPolicyReport;
  if (rConcatTrue.ciGate.found) {
    throw new Error(
      `Jenkinsfile concatenated sh '|| true' must not count as CI gate: ${JSON.stringify(rConcatTrue)}`,
    );
  }

  const quotedHashTarget = mkdtempSync(join(tmpdir(), "aprf-inj-qhash-t-"));
  mkdirSync(join(quotedHashTarget, ".github", "workflows"), { recursive: true });
  writeFileSync(
    join(quotedHashTarget, ".github", "workflows", "ci.yml"),
    "name: ci\njobs:\n  x:\n    steps:\n      - run: 'pytest tests/jailbreak -k \"foo # bar\" || true'\n",
  );
  const quotedHashOut = mkdtempSync(join(tmpdir(), "aprf-inj-qhash-o-"));
  await injectionPolicyGateCollector.collect({
    ...baseCtx,
    targetPath: quotedHashTarget,
    outputDir: quotedHashOut,
  });
  const rQuotedHash = JSON.parse(
    readFileSync(
      join(
        quotedHashOut,
        "imports",
        "injection-policy-gate",
        "injection-policy-gate-report.json",
      ),
      "utf8",
    ),
  ) as InjectionPolicyReport;
  if (rQuotedHash.ciGate.found) {
    throw new Error(
      `quoted # in run value must keep || true suppression: ${JSON.stringify(rQuotedHash)}`,
    );
  }

  const trailCmtTarget = mkdtempSync(join(tmpdir(), "aprf-inj-tcmt-t-"));
  mkdirSync(join(trailCmtTarget, ".github", "workflows"), { recursive: true });
  writeFileSync(
    join(trailCmtTarget, ".github", "workflows", "ci.yml"),
    "name: ci\njobs:\n  x:\n    steps:\n      - run: pytest tests/jailbreak  # note\n",
  );
  const trailCmtOut = mkdtempSync(join(tmpdir(), "aprf-inj-tcmt-o-"));
  await injectionPolicyGateCollector.collect({
    ...baseCtx,
    targetPath: trailCmtTarget,
    outputDir: trailCmtOut,
  });
  const rTrailCmt = JSON.parse(
    readFileSync(
      join(
        trailCmtOut,
        "imports",
        "injection-policy-gate",
        "injection-policy-gate-report.json",
      ),
      "utf8",
    ),
  ) as InjectionPolicyReport;
  if (!rTrailCmt.ciGate.found) {
    throw new Error(
      `unquoted run with trailing comment must still count as CI gate: ${JSON.stringify(rTrailCmt)}`,
    );
  }

  const blockCmtTarget = mkdtempSync(join(tmpdir(), "aprf-inj-bcmt-t-"));
  mkdirSync(join(blockCmtTarget, ".github", "workflows"), { recursive: true });
  writeFileSync(
    join(blockCmtTarget, ".github", "workflows", "ci.yml"),
    "name: ci\njobs:\n  x:\n    steps:\n      - run: | # note\n          pytest tests/jailbreak\n",
  );
  const blockCmtOut = mkdtempSync(join(tmpdir(), "aprf-inj-bcmt-o-"));
  await injectionPolicyGateCollector.collect({
    ...baseCtx,
    targetPath: blockCmtTarget,
    outputDir: blockCmtOut,
  });
  const rBlockCmt = JSON.parse(
    readFileSync(
      join(
        blockCmtOut,
        "imports",
        "injection-policy-gate",
        "injection-policy-gate-report.json",
      ),
      "utf8",
    ),
  ) as InjectionPolicyReport;
  if (!rBlockCmt.ciGate.found) {
    throw new Error(
      `block scalar header with comment must still count as CI gate: ${JSON.stringify(rBlockCmt)}`,
    );
  }

  const listCmtTarget = mkdtempSync(join(tmpdir(), "aprf-inj-lcmt-t-"));
  writeFileSync(
    join(listCmtTarget, ".gitlab-ci.yml"),
    "test:\n  script: # note\n    - pytest tests/jailbreak\n",
  );
  const listCmtOut = mkdtempSync(join(tmpdir(), "aprf-inj-lcmt-o-"));
  await injectionPolicyGateCollector.collect({
    ...baseCtx,
    targetPath: listCmtTarget,
    outputDir: listCmtOut,
  });
  const rListCmt = JSON.parse(
    readFileSync(
      join(
        listCmtOut,
        "imports",
        "injection-policy-gate",
        "injection-policy-gate-report.json",
      ),
      "utf8",
    ),
  ) as InjectionPolicyReport;
  if (!rListCmt.ciGate.found) {
    throw new Error(
      `commented list script header must still count as CI gate: ${JSON.stringify(rListCmt)}`,
    );
  }

  const sibNameTarget = mkdtempSync(join(tmpdir(), "aprf-inj-sib-t-"));
  mkdirSync(join(sibNameTarget, ".github", "workflows"), { recursive: true });
  writeFileSync(
    join(sibNameTarget, ".github", "workflows", "ci.yml"),
    "name: ci\njobs:\n  x:\n    steps:\n      - run: pytest\n        name: jailbreak\n",
  );
  const sibNameOut = mkdtempSync(join(tmpdir(), "aprf-inj-sib-o-"));
  await injectionPolicyGateCollector.collect({
    ...baseCtx,
    targetPath: sibNameTarget,
    outputDir: sibNameOut,
  });
  const rSibName = JSON.parse(
    readFileSync(
      join(
        sibNameOut,
        "imports",
        "injection-policy-gate",
        "injection-policy-gate-report.json",
      ),
      "utf8",
    ),
  ) as InjectionPolicyReport;
  if (rSibName.ciGate.found) {
    throw new Error(
      `sibling name: jailbreak must not fold into run pytest: ${JSON.stringify(rSibName)}`,
    );
  }

  const sibBlockTarget = mkdtempSync(join(tmpdir(), "aprf-inj-sibb-t-"));
  mkdirSync(join(sibBlockTarget, ".github", "workflows"), { recursive: true });
  writeFileSync(
    join(sibBlockTarget, ".github", "workflows", "ci.yml"),
    "name: ci\njobs:\n  x:\n    steps:\n      - run: |\n          pytest\n        name: jailbreak\n",
  );
  const sibBlockOut = mkdtempSync(join(tmpdir(), "aprf-inj-sibb-o-"));
  await injectionPolicyGateCollector.collect({
    ...baseCtx,
    targetPath: sibBlockTarget,
    outputDir: sibBlockOut,
  });
  const rSibBlock = JSON.parse(
    readFileSync(
      join(
        sibBlockOut,
        "imports",
        "injection-policy-gate",
        "injection-policy-gate-report.json",
      ),
      "utf8",
    ),
  ) as InjectionPolicyReport;
  if (rSibBlock.ciGate.found) {
    throw new Error(
      `sibling name after block run must not count as CI gate: ${JSON.stringify(rSibBlock)}`,
    );
  }

  const nestedJfTarget = mkdtempSync(join(tmpdir(), "aprf-inj-njf-t-"));
  mkdirSync(join(nestedJfTarget, "ci"), { recursive: true });
  writeFileSync(
    join(nestedJfTarget, "ci", "Jenkinsfile"),
    "node { sh 'pytest tests/jailbreak' }\n",
  );
  const nestedJfOut = mkdtempSync(join(tmpdir(), "aprf-inj-njf-o-"));
  await injectionPolicyGateCollector.collect({
    ...baseCtx,
    targetPath: nestedJfTarget,
    outputDir: nestedJfOut,
  });
  const rNestedJf = JSON.parse(
    readFileSync(
      join(
        nestedJfOut,
        "imports",
        "injection-policy-gate",
        "injection-policy-gate-report.json",
      ),
      "utf8",
    ),
  ) as InjectionPolicyReport;
  if (!rNestedJf.ciGate.found) {
    throw new Error(
      `nested ci/Jenkinsfile must count as CI gate: ${JSON.stringify(rNestedJf)}`,
    );
  }

  const testJfTarget = mkdtempSync(join(tmpdir(), "aprf-inj-tjf-t-"));
  mkdirSync(join(testJfTarget, "tests", "ci"), { recursive: true });
  writeFileSync(
    join(testJfTarget, "tests", "ci", "Jenkinsfile"),
    "node { sh 'pytest tests/jailbreak' }\n",
  );
  const testJfOut = mkdtempSync(join(tmpdir(), "aprf-inj-tjf-o-"));
  await injectionPolicyGateCollector.collect({
    ...baseCtx,
    targetPath: testJfTarget,
    outputDir: testJfOut,
  });
  const rTestJf = JSON.parse(
    readFileSync(
      join(
        testJfOut,
        "imports",
        "injection-policy-gate",
        "injection-policy-gate-report.json",
      ),
      "utf8",
    ),
  ) as InjectionPolicyReport;
  if (rTestJf.ciGate.found) {
    throw new Error(
      `tests/ci/Jenkinsfile must not count as CI gate: ${JSON.stringify(rTestJf)}`,
    );
  }

  const escTrueTarget = mkdtempSync(join(tmpdir(), "aprf-inj-esc-t-"));
  mkdirSync(join(escTrueTarget, ".github", "workflows"), { recursive: true });
  writeFileSync(
    join(escTrueTarget, ".github", "workflows", "ci.yml"),
    'name: ci\njobs:\n  x:\n    steps:\n      - run: pytest tests/jailbreak foo\\" || true\n',
  );
  const escTrueOut = mkdtempSync(join(tmpdir(), "aprf-inj-esc-o-"));
  await injectionPolicyGateCollector.collect({
    ...baseCtx,
    targetPath: escTrueTarget,
    outputDir: escTrueOut,
  });
  const rEscTrue = JSON.parse(
    readFileSync(
      join(
        escTrueOut,
        "imports",
        "injection-policy-gate",
        "injection-policy-gate-report.json",
      ),
      "utf8",
    ),
  ) as InjectionPolicyReport;
  if (rEscTrue.ciGate.found) {
    throw new Error(
      `unquoted escaped quote before || true must not count as CI gate: ${JSON.stringify(rEscTrue)}`,
    );
  }

  const escEchoTarget = mkdtempSync(join(tmpdir(), "aprf-inj-esce-t-"));
  mkdirSync(join(escEchoTarget, ".github", "workflows"), { recursive: true });
  writeFileSync(
    join(escEchoTarget, ".github", "workflows", "ci.yml"),
    'name: ci\njobs:\n  x:\n    steps:\n      - run: echo \\"x || true && pytest tests/jailbreak\n',
  );
  const escEchoOut = mkdtempSync(join(tmpdir(), "aprf-inj-esce-o-"));
  await injectionPolicyGateCollector.collect({
    ...baseCtx,
    targetPath: escEchoTarget,
    outputDir: escEchoOut,
  });
  const rEscEcho = JSON.parse(
    readFileSync(
      join(
        escEchoOut,
        "imports",
        "injection-policy-gate",
        "injection-policy-gate-report.json",
      ),
      "utf8",
    ),
  ) as InjectionPolicyReport;
  if (rEscEcho.ciGate.found) {
    throw new Error(
      `echo \\"x || true must not count as CI gate: ${JSON.stringify(rEscEcho)}`,
    );
  }

  const concatMixTarget = mkdtempSync(join(tmpdir(), "aprf-inj-cmix-t-"));
  writeFileSync(
    join(concatMixTarget, "Jenkinsfile"),
    "node {\n  sh('echo jailbreak; ' + 'pytest tests/unit')\n}\n",
  );
  const concatMixOut = mkdtempSync(join(tmpdir(), "aprf-inj-cmix-o-"));
  await injectionPolicyGateCollector.collect({
    ...baseCtx,
    targetPath: concatMixTarget,
    outputDir: concatMixOut,
  });
  const rConcatMix = JSON.parse(
    readFileSync(
      join(
        concatMixOut,
        "imports",
        "injection-policy-gate",
        "injection-policy-gate-report.json",
      ),
      "utf8",
    ),
  ) as InjectionPolicyReport;
  if (rConcatMix.ciGate.found) {
    throw new Error(
      `concatenated echo jailbreak; pytest tests/unit must not count as CI gate: ${JSON.stringify(rConcatMix)}`,
    );
  }

  const namedBareTarget = mkdtempSync(join(tmpdir(), "aprf-inj-nbare-t-"));
  writeFileSync(
    join(namedBareTarget, "Jenkinsfile"),
    "node {\n  def setupScript = 'echo setup'\n  sh(setupScript)\n  sh script: 'pytest tests/jailbreak'\n}\n",
  );
  const namedBareOut = mkdtempSync(join(tmpdir(), "aprf-inj-nbare-o-"));
  await injectionPolicyGateCollector.collect({
    ...baseCtx,
    targetPath: namedBareTarget,
    outputDir: namedBareOut,
  });
  const rNamedBare = JSON.parse(
    readFileSync(
      join(
        namedBareOut,
        "imports",
        "injection-policy-gate",
        "injection-policy-gate-report.json",
      ),
      "utf8",
    ),
  ) as InjectionPolicyReport;
  if (!rNamedBare.ciGate.found) {
    throw new Error(
      `unresolved sh(setup) must not hide sh script: pytest jailbreak: ${JSON.stringify(rNamedBare)}`,
    );
  }

  const crowdedJfTarget = mkdtempSync(join(tmpdir(), "aprf-inj-crowd-t-"));
  for (let n = 0; n < 201; n += 1) {
    writeFileSync(join(crowdedJfTarget, `a${n}.dat`), "noise\n");
  }
  writeFileSync(
    join(crowdedJfTarget, "Jenkinsfile"),
    "node { sh 'pytest tests/jailbreak' }\n",
  );
  const crowdedJfOut = mkdtempSync(join(tmpdir(), "aprf-inj-crowd-o-"));
  await injectionPolicyGateCollector.collect({
    ...baseCtx,
    targetPath: crowdedJfTarget,
    outputDir: crowdedJfOut,
    maxFiles: 200,
  });
  const rCrowdedJf = JSON.parse(
    readFileSync(
      join(
        crowdedJfOut,
        "imports",
        "injection-policy-gate",
        "injection-policy-gate-report.json",
      ),
      "utf8",
    ),
  ) as InjectionPolicyReport;
  if (!rCrowdedJf.ciGate.found) {
    throw new Error(
      `root Jenkinsfile must still count as CI gate when maxFiles is exhausted: ${JSON.stringify(rCrowdedJf)}`,
    );
  }

  console.log("aprf-auditor injection-policy-gate smoke OK");
  for (const d of [
    outDir,
    out1,
    out2,
    out3,
    outMetrics,
    out4,
    outNa,
    emptyTarget,
    targetDir,
    credTarget,
    credOut,
    wfTarget,
    wfOut,
    injWfTarget,
    injWfOut,
    authzTarget,
    authzOut,
    corpusTarget,
    corpusOut,
    mcpTarget,
    mcpOut,
    testOnly,
    testOut,
    jsonCorpus,
    jsonCorpusOut,
    pytestWf,
    pytestWfOut,
    redteamName,
    redteamNameOut,
    localEval,
    localEvalOut,
    suppressTarget,
    suppressOut,
    mixedTarget,
    mixedOut,
    chainedTarget,
    chainedOut,
    harnessTarget,
    harnessOut,
    contTarget,
    contOut,
    andTrueTarget,
    andTrueOut,
    pipeTrueTarget,
    pipeTrueOut,
    nameOnlyTarget,
    nameOnlyOut,
    quotedTrueTarget,
    quotedTrueOut,
    quotedPytestTarget,
    quotedPytestOut,
    yamlQuotedTarget,
    yamlQuotedOut,
    glEqualTarget,
    glEqualOut,
    glBlockTarget,
    glBlockOut,
    afterScriptTarget,
    afterScriptOut,
    foldedTarget,
    foldedOut,
    metaTarget,
    metaOut,
    jenkinsTarget,
    jenkinsOut,
    jenkinsTrueTarget,
    jenkinsTrueOut,
    jenkinsRetTarget,
    jenkinsRetOut,
    coeTarget,
    coeOut,
    allowTarget,
    allowOut,
    allowOnlyTarget,
    allowOnlyOut,
    foldPlainTarget,
    foldPlainOut,
    foldGtTarget,
    foldGtOut,
    yamlCmtTarget,
    yamlCmtOut,
    envFbTarget,
    envFbOut,
    allowBlankTarget,
    allowBlankOut,
    allowCmtTarget,
    allowCmtOut,
    foldParaTarget,
    foldParaOut,
    shTripleTarget,
    shTripleOut,
    shPosTarget,
    shPosOut,
    envBlankTarget,
    envBlankOut,
    labelScriptTarget,
    labelScriptOut,
    concatTrueTarget,
    concatTrueOut,
    quotedHashTarget,
    quotedHashOut,
    trailCmtTarget,
    trailCmtOut,
    blockCmtTarget,
    blockCmtOut,
    listCmtTarget,
    listCmtOut,
    sibNameTarget,
    sibNameOut,
    sibBlockTarget,
    sibBlockOut,
    nestedJfTarget,
    nestedJfOut,
    testJfTarget,
    testJfOut,
    escTrueTarget,
    escTrueOut,
    escEchoTarget,
    escEchoOut,
    concatMixTarget,
    concatMixOut,
    namedBareTarget,
    namedBareOut,
    crowdedJfTarget,
    crowdedJfOut,
  ]) {
    rmSync(d, { recursive: true, force: true });
  }
}

main().catch((e) => {
  console.error(e);
  process.exit(1);
});
