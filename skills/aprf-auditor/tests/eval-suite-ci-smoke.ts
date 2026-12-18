/**
 * Smoke: eval-suite-ci needs full journey + change coverage for PASS.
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
  evalSuiteCiCollector,
  type EvalSuiteCiReport,
} from "../collectors/eval-suite-ci.ts";
import type { CollectorContext } from "../collectors/types.ts";

async function run(target: string, outDir: string): Promise<EvalSuiteCiReport> {
  await evalSuiteCiCollector.collect({
    targetPath: target,
    outputDir: outDir,
    assessedAt: new Date(),
    gitCommit: undefined,
    live: false,
    maxFiles: 2000,
  } as CollectorContext);
  return JSON.parse(
    readFileSync(
      join(outDir, "imports", "eval-suite-ci", "eval-suite-ci-report.json"),
      "utf8",
    ),
  );
}

async function main() {
  const root = mkdtempSync(join(tmpdir(), "aprf-evl-m1-"));
  try {
    const t1 = join(root, "t1");
    mkdirSync(join(t1, "evals"), { recursive: true });
    writeFileSync(
      join(t1, "evals", "promptfooconfig.yaml"),
      "description: offline eval suite for critical journey checkout\n",
    );
    const r1 = await run(t1, join(root, "o1"));
    if (
      r1.summary.statusHint !== "partial" ||
      r1.summary.evlM1Satisfied !== false
    ) {
      throw new Error(`partial expected: ${JSON.stringify(r1.summary)}`);
    }

    const t2 = join(root, "t2");
    mkdirSync(join(t2, "evals"), { recursive: true });
    mkdirSync(join(t2, ".github", "workflows"), { recursive: true });
    writeFileSync(
      join(t2, "evals", "journey_eval.yaml"),
      "eval_suite: critical_journey_registry offline eval\n",
    );
    writeFileSync(
      join(t2, ".github", "workflows", "eval.yml"),
      "on:\n  pull_request:\njobs:\n  eval:\n    runs-on: ubuntu-latest\n    steps:\n      - run: npx promptfoo eval\n",
    );
    const out2 = join(root, "o2");
    mkdirSync(join(out2, "imports", "eval-suite-ci"), { recursive: true });
    writeFileSync(
      join(out2, "imports", "eval-suite-ci", "coverage.json"),
      JSON.stringify({
        measuredAt: new Date().toISOString(),
        criticalJourneysMissingSuite: 0,
        relevantChangesMissingTriggerOrWaiver: 0,
      }),
    );
    const r2 = await run(t2, out2);
    if (r2.summary.statusHint !== "pass" || r2.summary.evlM1Satisfied !== true) {
      throw new Error(`pass expected: ${JSON.stringify(r2.summary)}`);
    }

    const t3 = join(root, "t3");
    mkdirSync(join(t3, "evals"), { recursive: true });
    writeFileSync(
      join(t3, "evals", "golden_suite.md"),
      "golden suite offline eval harness\n",
    );
    const out3 = join(root, "o3");
    mkdirSync(join(out3, "imports", "eval-suite-ci"), { recursive: true });
    writeFileSync(
      join(out3, "imports", "eval-suite-ci", "coverage.json"),
      JSON.stringify({
        measuredAt: new Date().toISOString(),
        criticalJourneysMissingSuite: 2,
        relevantChangesMissingTriggerOrWaiver: 0,
      }),
    );
    const r3 = await run(t3, out3);
    if (r3.summary.statusHint !== "fail" || r3.summary.evlM1Satisfied !== false) {
      throw new Error(`fail expected: ${JSON.stringify(r3.summary)}`);
    }
    const tCi = join(root, "t-ci");
    mkdirSync(join(tCi, ".github", "workflows"), { recursive: true });
    mkdirSync(join(tCi, "src"), { recursive: true });
    writeFileSync(join(tCi, "src", "app.py"), "import openai\nclient = openai.OpenAI()\n");
    writeFileSync(
      join(tCi, ".github", "workflows", "ci.yml"),
      "name: CI\non:\n  pull_request:\n  push:\njobs:\n  test:\n    runs-on: ubuntu-latest\n    steps:\n      - run: pytest\n",
    );
    const rCi = await run(tCi, join(root, "o-ci"));
    if (rCi.signals.ciTriggers.found) {
      throw new Error(
        `generic pull_request/push workflow must not count as eval CI: ${JSON.stringify(rCi.signals.ciTriggers)}`,
      );
    }
    if (rCi.summary.evalSignalsPresent) {
      throw new Error(
        `bare openai import must not count as eval signals: ${JSON.stringify(rCi.summary)}`,
      );
    }
    if (rCi.summary.statusHint === "partial") {
      throw new Error(
        `ciTriggers alone must not yield PARTIAL: ${JSON.stringify(rCi.summary)}`,
      );
    }
    if (rCi.summary.statusHint !== "not_demonstrated") {
      throw new Error(
        `in-scope AI app with no eval suite must be NOT_DEMONSTRATED, not N/A: ${JSON.stringify(rCi.summary)}`,
      );
    }

    const tDocs = join(root, "t-docs");
    mkdirSync(join(tDocs, "docs"), { recursive: true });
    mkdirSync(join(tDocs, "examples"), { recursive: true });
    mkdirSync(join(tDocs, ".github", "ISSUE_TEMPLATE"), { recursive: true });
    writeFileSync(
      join(tDocs, "docs", "evals.md"),
      "promptfoo eval suite for checkout\n",
    );
    writeFileSync(
      join(tDocs, "examples", "promptfooconfig.yaml"),
      "description: offline eval suite for checkout\n",
    );
    writeFileSync(
      join(tDocs, ".github", "ISSUE_TEMPLATE", "eval.yml"),
      "name: eval suite request\n",
    );
    writeFileSync(join(tDocs, "README.md"), "Run npx promptfoo eval\n");
    const rDocs = await run(tDocs, join(root, "o-docs"));
    if (rDocs.signals.suites.found || rDocs.summary.evalSignalsPresent) {
      throw new Error(
        `docs/examples/issue templates must not count as eval evidence: ${JSON.stringify(rDocs)}`,
      );
    }
    if (rDocs.summary.statusHint !== "not_demonstrated") {
      throw new Error(
        `docs-only tree must be NOT_DEMONSTRATED: ${JSON.stringify(rDocs.summary)}`,
      );
    }

    await evalSuiteCiCollector.collect({
      targetPath: tDocs,
      outputDir: join(root, "o-fw"),
      assessedAt: new Date(),
      live: false,
      maxFiles: 2000,
      systemType: "ai-framework",
    } as CollectorContext);
    const rFw = JSON.parse(
      readFileSync(
        join(root, "o-fw", "imports", "eval-suite-ci", "eval-suite-ci-report.json"),
        "utf8",
      ),
    ) as EvalSuiteCiReport;
    if (rFw.summary.statusHint !== "not_applicable") {
      throw new Error(
        `ai-framework with no eval suite may be N/A: ${JSON.stringify(rFw.summary)}`,
      );
    }

    const tEvalWf = join(root, "t-eval-wf");
    mkdirSync(join(tEvalWf, ".github", "workflows"), { recursive: true });
    writeFileSync(
      join(tEvalWf, ".github", "workflows", "run_evals.yml"),
      "name: run_evals\non:\n  pull_request:\njobs:\n  eval:\n    runs-on: ubuntu-latest\n    steps:\n      - run: npx promptfoo eval\n",
    );
    const rEvalWf = await run(tEvalWf, join(root, "o-eval-wf"));
    if (!rEvalWf.signals.ciTriggers.found) {
      throw new Error(
        `run_evals.yml must count as eval CI: ${JSON.stringify(rEvalWf.signals)}`,
      );
    }

    const tOnyx = join(root, "t-onyx");
    mkdirSync(join(tOnyx, ".github", "workflows"), { recursive: true });
    writeFileSync(
      join(tOnyx, ".github", "workflows", "pr-connector-filter-eval.yml"),
      "name: Connector Filter Eval\non:\n  pull_request:\njobs:\n  test:\n    runs-on: ubuntu-latest\n    steps:\n      - run: pytest tests/eval\n",
    );
    const rOnyx = await run(tOnyx, join(root, "o-onyx"));
    if (!rOnyx.signals.ciTriggers.found) {
      throw new Error(
        `pr-connector-filter-eval.yml must count as eval CI: ${JSON.stringify(rOnyx.signals)}`,
      );
    }

    const tRootCfg = join(root, "t-root-cfg");
    mkdirSync(tRootCfg, { recursive: true });
    writeFileSync(
      join(tRootCfg, "promptfooconfig.yaml"),
      "description: offline eval suite for checkout\n",
    );
    const rRootCfg = await run(tRootCfg, join(root, "o-root-cfg"));
    if (!rRootCfg.signals.suites.found) {
      throw new Error(
        `root promptfooconfig.yaml must count as a suite: ${JSON.stringify(rRootCfg.signals)}`,
      );
    }

    const tNamed = join(root, "t-named");
    mkdirSync(join(tNamed, ".github", "workflows"), { recursive: true });
    writeFileSync(
      join(tNamed, ".github", "workflows", "ci.yml"),
      "name: Offline eval suite\non:\n  pull_request:\njobs:\n  verify:\n    runs-on: ubuntu-latest\n    steps:\n      - run: npm run verify-ai\n",
    );
    const rNamed = await run(tNamed, join(root, "o-named"));
    if (!rNamed.signals.ciTriggers.found) {
      throw new Error(
        `workflow name "Offline eval suite" must count as eval CI: ${JSON.stringify(rNamed.signals)}`,
      );
    }

    const tHelm = join(root, "t-helm");
    mkdirSync(join(tHelm, "helm", "chart", "promptfoo"), { recursive: true });
    writeFileSync(
      join(tHelm, "helm", "chart", "promptfoo", "values.yaml"),
      "replicaCount: 1\nimage:\n  repository: promptfoo\n",
    );
    const rHelm = await run(tHelm, join(root, "o-helm"));
    if (rHelm.signals.suites.found || rHelm.summary.evalSignalsPresent) {
      throw new Error(
        `helm/chart/promptfoo must not count as an eval suite: ${JSON.stringify(rHelm)}`,
      );
    }

    const tKhoj = join(root, "t-khoj");
    mkdirSync(join(tKhoj, "tests", "evals"), { recursive: true });
    mkdirSync(join(tKhoj, ".github", "workflows"), { recursive: true });
    writeFileSync(
      join(tKhoj, "tests", "evals", "assistant_eval.py"),
      "def test_answer():\n    assert True\n",
    );
    writeFileSync(
      join(tKhoj, ".github", "workflows", "run_evals.yml"),
      "name: run_evals\non:\n  pull_request:\njobs:\n  eval:\n    runs-on: ubuntu-latest\n    steps:\n      - run: pytest tests/evals\n",
    );
    const rKhoj = await run(tKhoj, join(root, "o-khoj"));
    if (!rKhoj.signals.suites.found) {
      throw new Error(
        `tests/evals must count as an eval suite: ${JSON.stringify(rKhoj.signals)}`,
      );
    }
    if (!rKhoj.signals.ciTriggers.found) {
      throw new Error(
        `run_evals.yml must still count as eval CI: ${JSON.stringify(rKhoj.signals)}`,
      );
    }
    if (rKhoj.summary.statusHint === "not_demonstrated") {
      throw new Error(
        `khoj-style tests/evals + run_evals.yml must not stay NOT_DEMONSTRATED: ${JSON.stringify(rKhoj.summary)}`,
      );
    }

    const tCharts = join(root, "t-charts");
    mkdirSync(join(tCharts, "tests", "evals", "charts"), { recursive: true });
    writeFileSync(
      join(tCharts, "tests", "evals", "charts", "promptfooconfig.yaml"),
      "prompts:\n  - file://prompt.txt\nproviders:\n  - openai:gpt-4o-mini\n",
    );
    const rCharts = await run(tCharts, join(root, "o-charts"));
    if (!rCharts.signals.suites.found) {
      throw new Error(
        `tests/evals/charts/promptfooconfig.yaml must count as an eval suite: ${JSON.stringify(rCharts.signals)}`,
      );
    }

    const tClient = join(root, "t-client");
    mkdirSync(join(tClient, "litellm", "evals"), { recursive: true });
    writeFileSync(
      join(tClient, "litellm", "evals", "eval.py"),
      "class OpenAIEvalsClient:\n    def run(self):\n        return []\n",
    );
    const rClient = await run(tClient, join(root, "o-client"));
    if (rClient.signals.suites.found || rClient.summary.evalSignalsPresent) {
      throw new Error(
        `litellm/evals OpenAI Evals client must not count as a suite: ${JSON.stringify(rClient)}`,
      );
    }

    const tHarness = join(root, "t-harness");
    mkdirSync(join(tHarness, "litellm", "evals"), { recursive: true });
    mkdirSync(join(tHarness, "harness", "evaluation"), { recursive: true });
    writeFileSync(
      join(tHarness, "litellm", "evals", "eval.py"),
      "class OpenAIEvalsClient:\n    pass\n",
    );
    writeFileSync(
      join(tHarness, "harness", "evaluation", "suite.yaml"),
      "eval_suite:\n  name: quality\n",
    );
    const rHarness = await run(tHarness, join(root, "o-harness"));
    if (!rHarness.signals.suites.found) {
      throw new Error(
        `harness/evaluation must count as a suite: ${JSON.stringify(rHarness.signals)}`,
      );
    }
    if (
      rHarness.signals.suites.refs.some((ref) => ref.includes("litellm/evals"))
    ) {
      throw new Error(
        `suite refs must not include litellm/evals: ${JSON.stringify(rHarness.signals.suites.refs)}`,
      );
    }

    const tNested = join(root, "t-nested");
    mkdirSync(join(tNested, "services", "chat", "evals"), { recursive: true });
    writeFileSync(
      join(tNested, "services", "chat", "evals", "promptfooconfig.yaml"),
      "prompts:\n  - file://prompt.txt\nproviders:\n  - openai:gpt-4o-mini\n",
    );
    const rNested = await run(tNested, join(root, "o-nested"));
    if (!rNested.signals.suites.found) {
      throw new Error(
        `services/chat/evals/promptfooconfig.yaml must count as a suite: ${JSON.stringify(rNested.signals)}`,
      );
    }

    const tCases = join(root, "t-cases");
    mkdirSync(join(tCases, "services", "chat", "evals"), { recursive: true });
    writeFileSync(
      join(tCases, "services", "chat", "evals", "cases.yaml"),
      "cases:\n  - input: hello\n    expected: hi\n",
    );
    const rCases = await run(tCases, join(root, "o-cases"));
    if (!rCases.signals.suites.found) {
      throw new Error(
        `services/chat/evals/cases.yaml must count as a suite: ${JSON.stringify(rCases.signals)}`,
      );
    }

    const tPkgClient = join(root, "t-pkg-client");
    mkdirSync(join(tPkgClient, "pkg", "evals"), { recursive: true });
    writeFileSync(
      join(tPkgClient, "pkg", "evals", "client.py"),
      "class OpenAIEvalsClient:\n    def run(self):\n        return []\n",
    );
    const rPkgClient = await run(tPkgClient, join(root, "o-pkg-client"));
    if (
      rPkgClient.signals.suites.found ||
      rPkgClient.summary.evalSignalsPresent
    ) {
      throw new Error(
        `pkg/evals/client.py must not count as a suite: ${JSON.stringify(rPkgClient)}`,
      );
    }

    const tPkgSuite = join(root, "t-pkg-suite");
    mkdirSync(join(tPkgSuite, "pkg", "evals"), { recursive: true });
    writeFileSync(
      join(tPkgSuite, "pkg", "evals", "suite.yaml"),
      "eval_suite:\n  name: quality\n",
    );
    const rPkgSuite = await run(tPkgSuite, join(root, "o-pkg-suite"));
    if (!rPkgSuite.signals.suites.found) {
      throw new Error(
        `pkg/evals/suite.yaml must count as a suite: ${JSON.stringify(rPkgSuite.signals)}`,
      );
    }

    const tPkgSdk = join(root, "t-pkg-sdk");
    mkdirSync(join(tPkgSdk, "pkg", "evals"), { recursive: true });
    writeFileSync(
      join(tPkgSdk, "pkg", "evals", "eval.py"),
      "def run_eval(client):\n    return client.run()\n",
    );
    const rPkgSdk = await run(tPkgSdk, join(root, "o-pkg-sdk"));
    if (rPkgSdk.signals.suites.found || rPkgSdk.summary.evalSignalsPresent) {
      throw new Error(
        `pkg/evals/eval.py must not count as a suite: ${JSON.stringify(rPkgSdk)}`,
      );
    }

    const tGolden = join(root, "t-pkg-golden");
    mkdirSync(join(tGolden, "pkg", "evals"), { recursive: true });
    writeFileSync(
      join(tGolden, "pkg", "evals", "golden_set.json"),
      '{"cases":[{"input":"hi","expected":"hello"}]}\n',
    );
    const rGolden = await run(tGolden, join(root, "o-pkg-golden"));
    if (!rGolden.signals.suites.found) {
      throw new Error(
        `pkg/evals/golden_set.json must count as a suite: ${JSON.stringify(rGolden.signals)}`,
      );
    }

    const tPkgTest = join(root, "t-pkg-test");
    mkdirSync(join(tPkgTest, "pkg", "evals"), { recursive: true });
    writeFileSync(
      join(tPkgTest, "pkg", "evals", "test_accuracy.py"),
      "def test_accuracy():\n    assert True\n",
    );
    const rPkgTest = await run(tPkgTest, join(root, "o-pkg-test"));
    if (!rPkgTest.signals.suites.found) {
      throw new Error(
        `pkg/evals/test_accuracy.py must count as a suite: ${JSON.stringify(rPkgTest.signals)}`,
      );
    }

    const tAccuracy = join(root, "t-accuracy");
    mkdirSync(join(tAccuracy, "services", "chat", "evals"), { recursive: true });
    writeFileSync(
      join(tAccuracy, "services", "chat", "evals", "accuracy.py"),
      "def test_accuracy():\n    assert True\n",
    );
    const rAccuracy = await run(tAccuracy, join(root, "o-accuracy"));
    if (!rAccuracy.signals.suites.found) {
      throw new Error(
        `services/chat/evals/accuracy.py must count as a suite: ${JSON.stringify(rAccuracy.signals)}`,
      );
    }

    console.log("eval-suite-ci smoke OK");
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
}
main().catch((e) => {
  console.error(e);
  process.exit(1);
});
