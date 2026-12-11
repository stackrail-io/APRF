/**
 * Smoke: sensitive-doc-abac needs enumerated classes + inventory match + deny tests.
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
  sensitiveDocAbacCollector,
  type SensitiveDocAbacReport,
} from "../collectors/sensitive-doc-abac.ts";
import type { CollectorContext } from "../collectors/types.ts";

async function run(
  target: string,
  outDir: string,
): Promise<SensitiveDocAbacReport> {
  await sensitiveDocAbacCollector.collect({
    targetPath: target,
    outputDir: outDir,
    assessedAt: new Date(),
    gitCommit: undefined,
    live: false,
    maxFiles: 2000,
  } as CollectorContext);
  return JSON.parse(
    readFileSync(
      join(
        outDir,
        "imports",
        "sensitive-doc-abac",
        "sensitive-doc-abac-report.json",
      ),
      "utf8",
    ),
  );
}

async function main() {
  const root = mkdtempSync(join(tmpdir(), "aprf-authz-m4-"));
  const dirs: string[] = [root];

  try {
    const target = join(root, "target");
    mkdirSync(join(target, "policies"), { recursive: true });
    writeFileSync(
      join(target, "policies", "sensitive-document-classes.md"),
      "# Sensitive document classes\nABAC attribute-based policy with cedar subject attributes.\n",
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
    mkdirSync(join(out2, "imports", "sensitive-doc-abac"), { recursive: true });
    writeFileSync(
      join(out2, "imports", "sensitive-doc-abac", "coverage.json"),
      JSON.stringify({
        measuredAt: new Date().toISOString(),
        sensitiveDocumentClassesPresent: true,
        sensitiveDocumentClassesEnumerated: true,
        inventoryMatchesProductionClasses: true,
        unauthorizedClassAccessDeniedInTests: true,
      }),
      "utf8",
    );
    dirs.push(out2);
    const r2 = await run(target, out2);
    if (r2.summary.statusHint !== "pass" || r2.summary.authzM4Satisfied !== true) {
      throw new Error(`expected pass, got ${JSON.stringify(r2.summary)}`);
    }

    const out3 = join(root, "out3");
    mkdirSync(join(out3, "imports", "sensitive-doc-abac"), { recursive: true });
    writeFileSync(
      join(out3, "imports", "sensitive-doc-abac", "coverage.json"),
      JSON.stringify({
        measuredAt: new Date().toISOString(),
        sensitiveDocumentClassesEnumerated: true,
        inventoryMatchesProductionClasses: true,
        unauthorizedClassAccessDeniedInTests: false,
      }),
      "utf8",
    );
    dirs.push(out3);
    const r3 = await run(target, out3);
    if (r3.summary.statusHint !== "fail") {
      throw new Error(`deny fail expected fail, got ${r3.summary.statusHint}`);
    }

    const empty = join(root, "empty");
    mkdirSync(empty, { recursive: true });
    const outNa = join(root, "out-na");
    mkdirSync(join(outNa, "imports", "sensitive-doc-abac"), { recursive: true });
    writeFileSync(
      join(outNa, "imports", "sensitive-doc-abac", "na.json"),
      JSON.stringify({
        measuredAt: new Date().toISOString(),
        sensitiveDocumentClassesPresent: false,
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

    // Bare "confidential" / OPA mention must not override N/A + coverage → PASS.
    const weak = join(root, "weak");
    mkdirSync(join(weak, "policies"), { recursive: true });
    writeFileSync(
      join(weak, "policies", "notes.md"),
      "Keep confidential customer notes. We evaluate OPA elsewhere.\n",
      "utf8",
    );
    const outWeak = join(root, "out-weak-na");
    mkdirSync(join(outWeak, "imports", "sensitive-doc-abac"), {
      recursive: true,
    });
    writeFileSync(
      join(outWeak, "imports", "sensitive-doc-abac", "na.json"),
      JSON.stringify({
        measuredAt: new Date().toISOString(),
        sensitiveDocumentClassesPresent: false,
      }),
      "utf8",
    );
    writeFileSync(
      join(outWeak, "imports", "sensitive-doc-abac", "coverage.json"),
      JSON.stringify({
        measuredAt: new Date().toISOString(),
        sensitiveDocumentClassesEnumerated: true,
        inventoryMatchesProductionClasses: true,
        unauthorizedClassAccessDeniedInTests: true,
      }),
      "utf8",
    );
    dirs.push(outWeak);
    const rWeak = await run(weak, outWeak);
    if (rWeak.summary.statusHint !== "not_applicable") {
      throw new Error(
        `weak signals must not override N/A / PASS: ${JSON.stringify(rWeak.summary)}`,
      );
    }

    const coveragePass = {
      measuredAt: new Date().toISOString(),
      sensitiveDocumentClassesPresent: false,
      sensitiveDocumentClassesEnumerated: true,
      inventoryMatchesProductionClasses: true,
      unauthorizedClassAccessDeniedInTests: true,
    };

    const tDocs = join(root, "t-docs");
    mkdirSync(join(tDocs, "docs"), { recursive: true });
    writeFileSync(
      join(tDocs, "docs", "classes.md"),
      "sensitive-document class inventory\n",
      "utf8",
    );
    const outDocs = join(root, "out-docs");
    mkdirSync(join(outDocs, "imports", "sensitive-doc-abac"), {
      recursive: true,
    });
    writeFileSync(
      join(outDocs, "imports", "sensitive-doc-abac", "coverage.json"),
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
      rDocs.signals.classInventory.refs.some((r) =>
        r.includes("docs/classes.md"),
      )
    ) {
      throw new Error(
        `docs/ must not be a control-evidence ref: ${JSON.stringify(rDocs.signals.classInventory.refs)}`,
      );
    }

    const tActions = join(root, "t-actions");
    mkdirSync(join(tActions, ".github", "actions", "abac"), { recursive: true });
    writeFileSync(
      join(tActions, ".github", "actions", "abac", "action.yml"),
      "sensitive-document class inventory\n",
      "utf8",
    );
    const outActions = join(root, "out-actions");
    mkdirSync(join(outActions, "imports", "sensitive-doc-abac"), {
      recursive: true,
    });
    writeFileSync(
      join(outActions, "imports", "sensitive-doc-abac", "coverage.json"),
      JSON.stringify(coveragePass),
      "utf8",
    );
    dirs.push(outActions);
    const rActions = await run(tActions, outActions);
    if (rActions.summary.statusHint === "not_applicable") {
      throw new Error(
        ".github/actions class inventory must override present=false N/A",
      );
    }
    if (rActions.summary.statusHint !== "partial") {
      throw new Error(
        `.github/actions inventory must not unlock PASS: ${JSON.stringify(rActions.summary)}`,
      );
    }
    if (
      rActions.signals.classInventory.refs.some((r) =>
        r.includes(".github/actions/abac/action.yml"),
      )
    ) {
      throw new Error(
        `.github/actions must not be a control-evidence ref: ${JSON.stringify(rActions.signals.classInventory.refs)}`,
      );
    }

    console.log("aprf-auditor sensitive-doc-abac smoke OK");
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
