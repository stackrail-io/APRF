/**
 * Smoke: policy-as-code needs rules-as-code + CI/admission + ≤90d deny evidence.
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
  policyAsCodeCollector,
  type PolicyAsCodeReport,
} from "../collectors/policy-as-code.ts";
import type { CollectorContext } from "../collectors/types.ts";

async function run(
  target: string,
  outDir: string,
): Promise<PolicyAsCodeReport> {
  await policyAsCodeCollector.collect({
    targetPath: target,
    outputDir: outDir,
    assessedAt: new Date(),
    gitCommit: undefined,
    live: false,
    maxFiles: 2000,
  } as CollectorContext);
  return JSON.parse(
    readFileSync(
      join(outDir, "imports", "policy-as-code", "policy-as-code-report.json"),
      "utf8",
    ),
  );
}

async function main() {
  const root = mkdtempSync(join(tmpdir(), "aprf-authz-r1-"));
  const dirs: string[] = [root];

  try {
    const target = join(root, "target");
    mkdirSync(join(target, "policies"), { recursive: true });
    writeFileSync(
      join(target, "policies", "tool_access.rego"),
      "package tool.access\n# OPA policy-as-code for tool_access allow/deny\n",
      "utf8",
    );
    writeFileSync(
      join(target, "policies", "ci-policy-check.yml"),
      "name: policy-check\n# conftest / opa-test admission gate\n",
      "utf8",
    );
    const out1 = join(root, "out1");
    mkdirSync(out1, { recursive: true });
    dirs.push(out1);
    const r1 = await run(target, out1);
    if (r1.summary.statusHint !== "partial") {
      throw new Error(`signals-only expected partial, got ${r1.summary.statusHint}`);
    }

    const out2 = join(root, "out2");
    mkdirSync(join(out2, "imports", "policy-as-code"), { recursive: true });
    writeFileSync(
      join(out2, "imports", "policy-as-code", "coverage.json"),
      JSON.stringify({
        measuredAt: new Date().toISOString(),
        toolOrModelAccessControlPresent: true,
        toolAndModelAccessRulesAsCode: true,
        ciOrAdmissionEnforcementPresent: true,
        lastFailingToPassingPolicyChangeShowsDenyWithin90Days: true,
      }),
      "utf8",
    );
    dirs.push(out2);
    const r2 = await run(target, out2);
    if (r2.summary.statusHint !== "pass" || r2.summary.authzR1Satisfied !== true) {
      throw new Error(`expected pass, got ${JSON.stringify(r2.summary)}`);
    }

    const out3 = join(root, "out3");
    mkdirSync(join(out3, "imports", "policy-as-code"), { recursive: true });
    writeFileSync(
      join(out3, "imports", "policy-as-code", "coverage.json"),
      JSON.stringify({
        measuredAt: new Date().toISOString(),
        toolAndModelAccessRulesAsCode: true,
        ciOrAdmissionEnforcementPresent: true,
        lastFailingToPassingPolicyChangeShowsDenyWithin90Days: false,
      }),
      "utf8",
    );
    dirs.push(out3);
    const r3 = await run(target, out3);
    if (r3.summary.statusHint !== "fail") {
      throw new Error(`deny missing expected fail, got ${r3.summary.statusHint}`);
    }

    const empty = join(root, "empty");
    mkdirSync(empty, { recursive: true });
    const outNa = join(root, "out-na");
    mkdirSync(join(outNa, "imports", "policy-as-code"), { recursive: true });
    writeFileSync(
      join(outNa, "imports", "policy-as-code", "na.json"),
      JSON.stringify({
        measuredAt: new Date().toISOString(),
        toolOrModelAccessControlPresent: false,
      }),
      "utf8",
    );
    dirs.push(outNa);
    const rNa = await run(empty, outNa);
    if (rNa.summary.statusHint !== "not_applicable") {
      throw new Error(
        `expected not_applicable, got ${rNa.summary.statusHint} notes=${rNa.notes.join("; ")}`,
      );
    }

    // Bare OPA mention + N/A + coverage (incl. weak policyAsCodePresent alias)
    // must not unlock AUTHZ-R1 PASS.
    const weak = join(root, "weak");
    mkdirSync(join(weak, "policies"), { recursive: true });
    writeFileSync(
      join(weak, "policies", "infra.md"),
      "We run OPA and conftest in some pipelines.\n",
      "utf8",
    );
    const outWeak = join(root, "out-weak-na");
    mkdirSync(join(outWeak, "imports", "policy-as-code"), { recursive: true });
    writeFileSync(
      join(outWeak, "imports", "policy-as-code", "na.json"),
      JSON.stringify({
        measuredAt: new Date().toISOString(),
        toolOrModelAccessControlPresent: false,
      }),
      "utf8",
    );
    writeFileSync(
      join(outWeak, "imports", "policy-as-code", "coverage.json"),
      JSON.stringify({
        measuredAt: new Date().toISOString(),
        policyAsCodePresent: true,
        ciOrAdmissionEnforcementPresent: true,
        lastFailingToPassingPolicyChangeShowsDenyWithin90Days: true,
      }),
      "utf8",
    );
    dirs.push(outWeak);
    const rWeak = await run(weak, outWeak);
    if (rWeak.summary.statusHint !== "not_applicable") {
      throw new Error(
        `weak OPA/N/A must not override to PASS: ${JSON.stringify(rWeak.summary)}`,
      );
    }

    // policyAsCodePresent alone (no toolAndModelAccessRulesAsCode) must not PASS.
    const outAlias = join(root, "out-alias");
    mkdirSync(join(outAlias, "imports", "policy-as-code"), { recursive: true });
    writeFileSync(
      join(outAlias, "imports", "policy-as-code", "coverage.json"),
      JSON.stringify({
        measuredAt: new Date().toISOString(),
        toolOrModelAccessControlPresent: true,
        policyAsCodePresent: true,
        ciOrAdmissionEnforcementPresent: true,
        lastFailingToPassingPolicyChangeShowsDenyWithin90Days: true,
      }),
      "utf8",
    );
    dirs.push(outAlias);
    const rAlias = await run(empty, outAlias);
    if (rAlias.summary.statusHint === "pass") {
      throw new Error(
        "policyAsCodePresent alias must not unlock AUTHZ-R1 PASS without toolAndModelAccessRulesAsCode",
      );
    }

    const coveragePass = {
      measuredAt: new Date().toISOString(),
      toolOrModelAccessControlPresent: false,
      toolAndModelAccessRulesAsCode: true,
      ciOrAdmissionEnforcementPresent: true,
      lastFailingToPassingPolicyChangeShowsDenyWithin90Days: true,
    };

    const outRepoNa = join(root, "out-repo-na");
    mkdirSync(join(outRepoNa, "imports", "policy-as-code"), { recursive: true });
    writeFileSync(
      join(outRepoNa, "imports", "policy-as-code", "coverage.json"),
      JSON.stringify(coveragePass),
      "utf8",
    );
    dirs.push(outRepoNa);
    const rRepoNa = await run(target, outRepoNa);
    if (
      rRepoNa.summary.statusHint !== "pass" ||
      rRepoNa.summary.authzR1Satisfied !== true
    ) {
      throw new Error(
        `in-repo tool/model access + present=false + metrics should pass: ${JSON.stringify(rRepoNa.summary)}`,
      );
    }

    const tDocs = join(root, "t-docs");
    mkdirSync(join(tDocs, "docs"), { recursive: true });
    writeFileSync(
      join(tDocs, "docs", "authz.md"),
      "tool_access policy for model_permission allow/deny\n",
      "utf8",
    );
    const outDocs = join(root, "out-docs");
    mkdirSync(join(outDocs, "imports", "policy-as-code"), { recursive: true });
    writeFileSync(
      join(outDocs, "imports", "policy-as-code", "coverage.json"),
      JSON.stringify(coveragePass),
      "utf8",
    );
    dirs.push(outDocs);
    const rDocs = await run(tDocs, outDocs);
    if (rDocs.summary.statusHint === "not_applicable") {
      throw new Error("docs inventory must override present=false N/A");
    }
    if (rDocs.summary.statusHint !== "partial") {
      throw new Error(
        `docs inventory must not unlock PASS: ${JSON.stringify(rDocs.summary)}`,
      );
    }
    if (
      rDocs.signals.toolModelAccess.refs.some((r) => r.includes("docs/authz.md"))
    ) {
      throw new Error(
        `docs/ must not be a control-evidence ref: ${JSON.stringify(rDocs.signals.toolModelAccess.refs)}`,
      );
    }

    const tActions = join(root, "t-actions");
    mkdirSync(join(tActions, ".github", "actions", "policy"), {
      recursive: true,
    });
    writeFileSync(
      join(tActions, ".github", "actions", "policy", "action.yml"),
      "tool_access policy\n",
      "utf8",
    );
    const outActions = join(root, "out-actions");
    mkdirSync(join(outActions, "imports", "policy-as-code"), {
      recursive: true,
    });
    writeFileSync(
      join(outActions, "imports", "policy-as-code", "coverage.json"),
      JSON.stringify(coveragePass),
      "utf8",
    );
    dirs.push(outActions);
    const rActions = await run(tActions, outActions);
    if (rActions.summary.statusHint === "not_applicable") {
      throw new Error(
        ".github/actions tool_access must override present=false N/A",
      );
    }
    if (rActions.summary.statusHint !== "partial") {
      throw new Error(
        `.github/actions inventory must not unlock PASS: ${JSON.stringify(rActions.summary)}`,
      );
    }
    if (
      rActions.signals.toolModelAccess.refs.some((r) =>
        r.includes(".github/actions/policy/action.yml"),
      )
    ) {
      throw new Error(
        `.github/actions must not be a control-evidence ref: ${JSON.stringify(rActions.signals.toolModelAccess.refs)}`,
      );
    }

    const tWf = join(root, "t-wf");
    mkdirSync(join(tWf, ".github", "workflows"), { recursive: true });
    writeFileSync(
      join(tWf, ".github", "workflows", "policy-check.yml"),
      "name: policy-check\non:\n  pull_request:\njobs:\n  opa-test:\n    runs-on: ubuntu-latest\n    steps:\n      - run: conftest test policies --policy tool_access\n",
      "utf8",
    );
    const outWf = join(root, "out-wf");
    mkdirSync(join(outWf, "imports", "policy-as-code"), { recursive: true });
    writeFileSync(
      join(outWf, "imports", "policy-as-code", "coverage.json"),
      JSON.stringify(coveragePass),
      "utf8",
    );
    dirs.push(outWf);
    const rWf = await run(tWf, outWf);
    if (
      !rWf.signals.toolModelAccess.refs.some((r) =>
        r.includes(".github/workflows/policy-check.yml"),
      )
    ) {
      throw new Error(
        `policy-as-code must cite .github/workflows: ${JSON.stringify(rWf.signals)}`,
      );
    }
    if (rWf.summary.statusHint === "not_applicable") {
      throw new Error(
        `workflow tool_access must override present=false N/A: ${JSON.stringify(rWf.summary)}`,
      );
    }

    console.log("aprf-auditor policy-as-code smoke OK");
  } finally {
    for (const d of dirs) {
      try {
        rmSync(d, { recursive: true, force: true });
      } catch {
        /* ignore */
      }
    }
  }
}

main().catch((e) => {
  console.error(e);
  process.exit(1);
});
