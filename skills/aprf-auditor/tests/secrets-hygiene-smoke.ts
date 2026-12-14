/**
 * Smoke: secrets-hygiene needs manager + coverage import (0 privileged,
 * 100% resolved, prompts covered, measuredAt ≤90d); CI config alone ≠ PASS.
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
  secretsHygieneCollector,
  type SecretsHygieneReport,
} from "../collectors/secrets-hygiene.ts";
import type { CollectorContext } from "../collectors/types.ts";

async function run(
  target: string,
  outDir: string,
): Promise<SecretsHygieneReport> {
  await secretsHygieneCollector.collect({
    targetPath: target,
    outputDir: outDir,
    assessedAt: new Date(),
    live: false,
    maxFiles: 200,
  } as CollectorContext);
  return JSON.parse(
    readFileSync(
      join(outDir, "imports", "secrets-hygiene", "secrets-hygiene-report.json"),
      "utf8",
    ),
  );
}

function coverage(extra: Record<string, unknown> = {}) {
  return JSON.stringify({
    measuredAt: new Date().toISOString(),
    privilegedSecretsInReposPromptsOrClientBundles: 0,
    productionRuntimeSecretsResolvedFromSecretsManagerPct: 100,
    secretScanCoversPromptsAndFixtures: true,
    ...extra,
  });
}

async function main() {
  const root = mkdtempSync(join(tmpdir(), "aprf-sec2-m1-"));
  try {
    const tEmpty = join(root, "t-empty");
    mkdirSync(tEmpty, { recursive: true });
    const r0 = await run(tEmpty, join(root, "o0"));
    if (r0.summary.statusHint !== "not_demonstrated") {
      throw new Error(`expected not_demonstrated, got ${r0.summary.statusHint}`);
    }

    const tScan = join(root, "t-scan");
    mkdirSync(join(tScan, ".github", "workflows"), { recursive: true });
    writeFileSync(
      join(tScan, ".github", "workflows", "secrets.yml"),
      `
name: secrets
on: push
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: gitleaks/gitleaks-action@v2
`,
    );
    const r1 = await run(tScan, join(root, "o1"));
    if (r1.summary.statusHint !== "partial") {
      throw new Error(`expected partial, got ${JSON.stringify(r1.summary)}`);
    }

    const tLeak = join(root, "t-leak");
    mkdirSync(tLeak, { recursive: true });
    // Assembled at runtime so this source file does not match secret scanners.
    const fakeAwsKey = ["AKIA", "JTESTKEYNOTREAL0"].join("");
    writeFileSync(join(tLeak, "leak.py"), `KEY = "${fakeAwsKey}"\n`);
    const r2 = await run(tLeak, join(root, "o2"));
    if (r2.summary.statusHint !== "fail" || r2.summary.embeddedCount < 1) {
      throw new Error(
        `expected fail with findings, got ${JSON.stringify(r2.summary)}`,
      );
    }
    if (JSON.stringify(r2).includes(fakeAwsKey)) {
      throw new Error("secret value leaked into report");
    }

    // Manager + scan config alone must stay PARTIAL (no vacuous PASS).
    const tPartial = join(root, "t-partial");
    mkdirSync(join(tPartial, ".github", "workflows"), { recursive: true });
    mkdirSync(join(tPartial, "deploy"), { recursive: true });
    writeFileSync(
      join(tPartial, ".github", "workflows", "secrets.yml"),
      `jobs:\n  scan:\n    steps:\n      - run: gitleaks detect\n`,
    );
    writeFileSync(
      join(tPartial, "deploy", "external-secret.yaml"),
      `apiVersion: external-secrets.io/v1beta1\nkind: ExternalSecret\nmetadata:\n  name: app\n`,
    );
    const rPartial = await run(tPartial, join(root, "o-partial"));
    if (rPartial.summary.statusHint !== "partial") {
      throw new Error(
        `manager+scan-config without import expected partial: ${JSON.stringify(rPartial.summary)}`,
      );
    }

    // PASS with manager + fresh coverage import.
    const outPass = join(root, "o-pass");
    mkdirSync(join(outPass, "imports", "secrets-hygiene"), { recursive: true });
    writeFileSync(
      join(outPass, "imports", "secrets-hygiene", "coverage.json"),
      coverage(),
    );
    const rPass = await run(tPartial, outPass);
    if (
      rPass.summary.sec2M1Satisfied !== true ||
      rPass.summary.statusHint !== "pass"
    ) {
      throw new Error(`expected pass, got ${JSON.stringify(rPass.summary)}`);
    }

    // Over-age measuredAt must not PASS.
    const outAged = join(root, "o-aged");
    mkdirSync(join(outAged, "imports", "secrets-hygiene"), { recursive: true });
    const aged = new Date();
    aged.setUTCDate(aged.getUTCDate() - 120);
    writeFileSync(
      join(outAged, "imports", "secrets-hygiene", "coverage.json"),
      coverage({ measuredAt: aged.toISOString() }),
    );
    const rAged = await run(tPartial, outAged);
    if (rAged.summary.statusHint === "pass") {
      throw new Error(
        `over-age measuredAt must not PASS: ${JSON.stringify(rAged.summary)}`,
      );
    }

    // N/A when no production runtime secrets.
    const outNa = join(root, "ona");
    mkdirSync(join(outNa, "imports", "secrets-hygiene"), { recursive: true });
    writeFileSync(
      join(outNa, "imports", "secrets-hygiene", "coverage.json"),
      JSON.stringify({
        measuredAt: new Date().toISOString(),
        productionRuntimeSecretsPresent: false,
      }),
    );
    const rNa = await run(tEmpty, outNa);
    if (rNa.summary.statusHint !== "not_applicable") {
      throw new Error(`N/A expected: ${JSON.stringify(rNa.summary)}`);
    }

    // In-repo manager blocks N/A launder.
    const outOverride = join(root, "o-override");
    mkdirSync(join(outOverride, "imports", "secrets-hygiene"), {
      recursive: true,
    });
    writeFileSync(
      join(outOverride, "imports", "secrets-hygiene", "coverage.json"),
      coverage({ productionRuntimeSecretsPresent: false }),
    );
    const rOverride = await run(tPartial, outOverride);
    if (rOverride.summary.statusHint === "not_applicable") {
      throw new Error("in-repo manager must block N/A launder");
    }
    if (rOverride.summary.statusHint !== "pass") {
      throw new Error(
        `override+metrics expected pass: ${JSON.stringify(rOverride.summary)}`,
      );
    }

    // Heuristic embeds + present=false must FAIL (not N/A).
    const outEmbedNa = join(root, "o-embed-na");
    mkdirSync(join(outEmbedNa, "imports", "secrets-hygiene"), {
      recursive: true,
    });
    writeFileSync(
      join(outEmbedNa, "imports", "secrets-hygiene", "coverage.json"),
      JSON.stringify({
        measuredAt: new Date().toISOString(),
        productionRuntimeSecretsPresent: false,
      }),
    );
    const rEmbedNa = await run(tLeak, outEmbedNa);
    if (rEmbedNa.summary.statusHint !== "fail") {
      throw new Error(
        `embeds+present=false expected fail, got ${JSON.stringify(rEmbedNa.summary)}`,
      );
    }

    // Empty SARIF runs must not attest privilegedSecrets…=0 / unlock PASS.
    const outSarif = join(root, "o-sarif");
    mkdirSync(join(outSarif, "imports", "secrets-hygiene"), {
      recursive: true,
    });
    writeFileSync(
      join(outSarif, "imports", "secrets-hygiene", "scan.sarif.json"),
      JSON.stringify({
        measuredAt: new Date().toISOString(),
        productionRuntimeSecretsResolvedFromSecretsManagerPct: 100,
        secretScanCoversPromptsAndFixtures: true,
        runs: [],
      }),
    );
    const rSarif = await run(tPartial, outSarif);
    if (rSarif.summary.statusHint === "pass") {
      throw new Error(
        `empty SARIF runs must not unlock PASS: ${JSON.stringify(rSarif.summary)}`,
      );
    }
    if (
      rSarif.importedResults
        .privilegedSecretsInReposPromptsOrClientBundles === 0
    ) {
      throw new Error(
        "empty SARIF must not set privilegedSecretsInReposPromptsOrClientBundles=0",
      );
    }

    // Failing privileged count beats N/A with no in-repo surface.
    const outFailNa = join(root, "o-fail-na");
    mkdirSync(join(outFailNa, "imports", "secrets-hygiene"), {
      recursive: true,
    });
    writeFileSync(
      join(outFailNa, "imports", "secrets-hygiene", "coverage.json"),
      JSON.stringify({
        measuredAt: new Date().toISOString(),
        productionRuntimeSecretsPresent: false,
        privilegedSecretsInReposPromptsOrClientBundles: 2,
      }),
    );
    const rFailNa = await run(tEmpty, outFailNa);
    if (rFailNa.summary.statusHint !== "fail") {
      throw new Error(
        `failing privileged count must beat N/A: ${JSON.stringify(rFailNa.summary)}`,
      );
    }

    // Fixture-only heuristic embeds must not block N/A (production-scoped only).
    const tFixtureLeak = join(root, "t-fixture-leak");
    mkdirSync(join(tFixtureLeak, "tests"), { recursive: true });
    // AKIA + 16 alnum chars (same shape as the production leak case above).
    const fakeFixtureKey = ["AKIA", "JFIXTUREKEYNOTR0"].join("");
    writeFileSync(
      join(tFixtureLeak, "tests", "sample_secrets.py"),
      `KEY = "${fakeFixtureKey}"\n`,
    );
    const outFixtureNa = join(root, "o-fixture-na");
    mkdirSync(join(outFixtureNa, "imports", "secrets-hygiene"), {
      recursive: true,
    });
    writeFileSync(
      join(outFixtureNa, "imports", "secrets-hygiene", "coverage.json"),
      JSON.stringify({
        measuredAt: new Date().toISOString(),
        productionRuntimeSecretsPresent: false,
      }),
    );
    const rFixtureNa = await run(tFixtureLeak, outFixtureNa);
    if (rFixtureNa.summary.statusHint !== "not_applicable") {
      throw new Error(
        `fixture-only embeds must allow N/A, got ${JSON.stringify(rFixtureNa.summary)}`,
      );
    }
    if ((rFixtureNa.summary.embeddedCount ?? 0) < 1) {
      throw new Error(
        "fixture embeds should remain visible in embeddedCount even when N/A",
      );
    }

    // Fixture-only SARIF findings must not gate FAIL / block N/A.
    const outSarifFixture = join(root, "o-sarif-fixture");
    mkdirSync(join(outSarifFixture, "imports", "secrets-hygiene"), {
      recursive: true,
    });
    writeFileSync(
      join(outSarifFixture, "imports", "secrets-hygiene", "scan.sarif.json"),
      JSON.stringify({
        measuredAt: new Date().toISOString(),
        productionRuntimeSecretsPresent: false,
        runs: [
          {
            results: [
              {
                locations: [
                  {
                    physicalLocation: {
                      artifactLocation: {
                        uri: "tests/sample_secrets.py",
                      },
                    },
                  },
                ],
              },
            ],
          },
        ],
      }),
    );
    const rSarifFixture = await run(tEmpty, outSarifFixture);
    if (rSarifFixture.summary.statusHint !== "not_applicable") {
      throw new Error(
        `fixture-only SARIF must allow N/A, got ${JSON.stringify(rSarifFixture.summary)} imported=${JSON.stringify(rSarifFixture.importedResults)}`,
      );
    }
    if (
      (rSarifFixture.importedResults.importedFixtureFindingCount ?? 0) < 1
    ) {
      throw new Error(
        "fixture SARIF findings should remain visible as importedFixtureFindingCount",
      );
    }
    if (
      (rSarifFixture.importedResults
        .privilegedSecretsInReposPromptsOrClientBundles ?? 0) > 0
    ) {
      throw new Error(
        "fixture SARIF findings must not raise the production gate metric",
      );
    }

    // Fixture-only heuristic embeds must not block PASS when coverage is clean.
    mkdirSync(join(tPartial, "tests"), { recursive: true });
    writeFileSync(
      join(tPartial, "tests", "sample_secrets.py"),
      `KEY = "${fakeFixtureKey}"\n`,
    );
    const outFixturePass = join(root, "o-fixture-pass");
    mkdirSync(join(outFixturePass, "imports", "secrets-hygiene"), {
      recursive: true,
    });
    writeFileSync(
      join(outFixturePass, "imports", "secrets-hygiene", "coverage.json"),
      coverage(),
    );
    const rFixturePass = await run(tPartial, outFixturePass);
    if (
      rFixturePass.summary.statusHint !== "pass" ||
      rFixturePass.summary.sec2M1Satisfied !== true
    ) {
      throw new Error(
        `fixture-only embeds must not block PASS: ${JSON.stringify(rFixturePass.summary)}`,
      );
    }

    const tFp = join(root, "t-fp");
    mkdirSync(join(tFp, "src"), { recursive: true });
    mkdirSync(join(tFp, "litellm"), { recursive: true });
    mkdirSync(join(tFp, "_next", "static", "chunks"), { recursive: true });
    const fakeSk = `sk-${"a".repeat(24)}`;
    writeFileSync(
      join(tFp, "src", "docs.py"),
      `"""Example usage\n${fakeSk}\n"""\napi_key = "xxxxxxxxxxxxxxxxxxxxxxxxxx"\n`,
    );
    writeFileSync(
      join(tFp, "src", "algolia.ts"),
      `export const ALGOLIA_SEARCH_ONLY_KEY = "algoliaSearchOnlyKeyValue12345";\n`,
    );
    writeFileSync(
      join(tFp, "src", "pem_header.py"),
      `print("-----BEGIN PRIVATE KEY-----")\n`,
    );
    writeFileSync(
      join(tFp, "litellm", "key_management_endpoints.py"),
      `def create_key():\n    """\n    ${"padding ".repeat(200)}\n    Example\n    ${fakeSk}\n    """\n    return True\n`,
    );
    writeFileSync(
      join(tFp, "src", "paren_doc.py"),
      `def create_key():\n    ("""Example\n    ${fakeSk}\n    """)\n    return True\n`,
    );
    writeFileSync(
      join(tFp, "src", "pem_end_only.py"),
      `print("""-----BEGIN PRIVATE KEY-----\\n-----END PRIVATE KEY-----""")\n`,
    );
    mkdirSync(join(tFp, "testdata"), { recursive: true });
    writeFileSync(
      join(tFp, "testdata", "sample_key.py"),
      `OPENAI_KEY = "${fakeSk}"\n`,
    );
    writeFileSync(
      join(tFp, "_next", "static", "chunks", "main.js"),
      `const k="${["AKIA", "JTESTKEYNOTREAL0"].join("")}";\n`,
    );
    const rFp = await run(tFp, join(root, "o-fp"));
    if (rFp.summary.statusHint === "fail") {
      throw new Error(
        `benchmark-style placeholders must not FAIL: ${JSON.stringify(rFp.summary)} ${JSON.stringify(rFp.embeddedFindings)}`,
      );
    }
    if (rFp.summary.statusHint === "partial") {
      throw new Error(
        `weak non-secret hits must not be PARTIAL: ${JSON.stringify(rFp.summary)} ${JSON.stringify(rFp.embeddedFindings)}`,
      );
    }
    if ((rFp.summary.embeddedInPromptsOrFixtures ?? 0) < 1) {
      throw new Error(
        `testdata/fixture heuristic hits must stay visible: ${JSON.stringify(rFp.summary)}`,
      );
    }

    const tCommentLeak = join(root, "t-comment-leak");
    mkdirSync(join(tCommentLeak, "src"), { recursive: true });
    writeFileSync(
      join(tCommentLeak, "src", "old.py"),
      `# KEY = "${fakeAwsKey}"\nprint("ok")\n`,
    );
    const rCommentLeak = await run(tCommentLeak, join(root, "o-comment-leak"));
    if (rCommentLeak.summary.statusHint !== "fail") {
      throw new Error(
        `commented-out AWS key must FAIL: ${JSON.stringify(rCommentLeak.summary)} ${JSON.stringify(rCommentLeak.embeddedFindings)}`,
      );
    }

    const tTrailExample = join(root, "t-trail-example");
    mkdirSync(join(tTrailExample, "src"), { recursive: true });
    writeFileSync(
      join(tTrailExample, "src", "config.py"),
      `KEY = "${fakeAwsKey}"  # see docs example later\n`,
    );
    const rTrailExample = await run(tTrailExample, join(root, "o-trail-example"));
    if (rTrailExample.summary.statusHint !== "fail") {
      throw new Error(
        `trailing "example" must not hide a real key: ${JSON.stringify(rTrailExample.summary)}`,
      );
    }

    const tPemBody = join(root, "t-pem-body");
    mkdirSync(join(tPemBody, "src"), { recursive: true });
    const pemBody = "A".repeat(80);
    writeFileSync(
      join(tPemBody, "src", "key.py"),
      `-----BEGIN PRIVATE KEY-----\n${pemBody}\n-----END PRIVATE KEY-----\n`,
    );
    const rPemBody = await run(tPemBody, join(root, "o-pem-body"));
    if (rPemBody.summary.statusHint !== "fail") {
      throw new Error(
        `PEM with a real-looking body must FAIL: ${JSON.stringify(rPemBody.summary)}`,
      );
    }

    const tPemEscaped = join(root, "t-pem-escaped");
    mkdirSync(join(tPemEscaped, "src"), { recursive: true });
    writeFileSync(
      join(tPemEscaped, "src", "key.json"),
      `{"pem":"-----BEGIN PRIVATE KEY-----\\n${pemBody}\\n-----END PRIVATE KEY-----"}`,
    );
    const rPemEscaped = await run(tPemEscaped, join(root, "o-pem-escaped"));
    if (rPemEscaped.summary.statusHint !== "fail") {
      throw new Error(
        `JSON-escaped PEM body must FAIL: ${JSON.stringify(rPemEscaped.summary)}`,
      );
    }

    const tPemEnc = join(root, "t-pem-enc");
    mkdirSync(join(tPemEnc, "src"), { recursive: true });
    writeFileSync(
      join(tPemEnc, "src", "key.py"),
      `-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: DES-EDE3-CBC,0123456789ABCDEF\n\n${pemBody}\n-----END RSA PRIVATE KEY-----\n`,
    );
    const rPemEnc = await run(tPemEnc, join(root, "o-pem-enc"));
    if (rPemEnc.summary.statusHint !== "fail") {
      throw new Error(
        `encrypted PEM with Proc-Type metadata must FAIL: ${JSON.stringify(rPemEnc.summary)}`,
      );
    }

    const tClosedDoc = join(root, "t-closed-doc");
    mkdirSync(join(tClosedDoc, "src"), { recursive: true });
    writeFileSync(
      join(tClosedDoc, "src", "mod.py"),
      `"""Closed module docstring."""\n# Example configuration\n${"padding ".repeat(80)}\nKEY = "${fakeAwsKey}"\n`,
    );
    const rClosedDoc = await run(tClosedDoc, join(root, "o-closed-doc"));
    if (rClosedDoc.summary.statusHint !== "fail") {
      throw new Error(
        `key after a closed docstring must FAIL: ${JSON.stringify(rClosedDoc.summary)} ${JSON.stringify(rClosedDoc.embeddedFindings)}`,
      );
    }

    const tJsMarker = join(root, "t-js-docstring-marker");
    mkdirSync(join(tJsMarker, "src"), { recursive: true });
    writeFileSync(
      join(tJsMarker, "src", "config.js"),
      `const marker = '"""Example';\n${"padding ".repeat(80)}\nconst KEY = "${fakeAwsKey}";\n`,
    );
    const rJsMarker = await run(tJsMarker, join(root, "o-js-docstring-marker"));
    if (rJsMarker.summary.statusHint !== "fail") {
      throw new Error(
        `JS """Example string must not hide a later key: ${JSON.stringify(rJsMarker.summary)} ${JSON.stringify(rJsMarker.embeddedFindings)}`,
      );
    }

    const tExampleProp = join(root, "t-example-prop");
    mkdirSync(join(tExampleProp, "src"), { recursive: true });
    writeFileSync(
      join(tExampleProp, "src", "config.ts"),
      `export const config = { label: "Example", key: "${fakeSk}" };\n`,
    );
    const rExampleProp = await run(tExampleProp, join(root, "o-example-prop"));
    if (rExampleProp.summary.statusHint !== "fail") {
      throw new Error(
        `unrelated Example property must not hide credential: ${JSON.stringify(rExampleProp.summary)}`,
      );
    }

    const tAssignedExample = join(root, "t-assigned-example");
    mkdirSync(join(tAssignedExample, "src"), { recursive: true });
    writeFileSync(
      join(tAssignedExample, "src", "config.py"),
      `config = """\n${"x".repeat(1000)}\nlabel = Example\n${fakeSk}\n"""\n`,
    );
    const rAssignedExample = await run(
      tAssignedExample,
      join(root, "o-assigned-example"),
    );
    if (rAssignedExample.summary.statusHint !== "fail") {
      throw new Error(
        `assigned triple-quoted Example string must FAIL: ${JSON.stringify(rAssignedExample.summary)} ${JSON.stringify(rAssignedExample.embeddedFindings)}`,
      );
    }

    const tPrefixedAssigned = join(root, "t-prefixed-assigned");
    mkdirSync(join(tPrefixedAssigned, "src"), { recursive: true });
    writeFileSync(
      join(tPrefixedAssigned, "src", "config.py"),
      `config = r"""\n${"x".repeat(1000)}\nlabel = Example\n${fakeSk}\n"""\n`,
    );
    const rPrefixedAssigned = await run(
      tPrefixedAssigned,
      join(root, "o-prefixed-assigned"),
    );
    if (rPrefixedAssigned.summary.statusHint !== "fail") {
      throw new Error(
        `assigned r""" Example string must FAIL: ${JSON.stringify(rPrefixedAssigned.summary)} ${JSON.stringify(rPrefixedAssigned.embeddedFindings)}`,
      );
    }

    const tPlaceholderComment = join(root, "t-ph-comment");
    mkdirSync(join(tPlaceholderComment, "src"), { recursive: true });
    writeFileSync(
      join(tPlaceholderComment, "src", "config.ts"),
      `// placeholder for an optional setting\nexport const OPENAI_KEY = "${fakeSk}";\n`,
    );
    const rPlaceholderComment = await run(
      tPlaceholderComment,
      join(root, "o-ph-comment"),
    );
    if (rPlaceholderComment.summary.statusHint !== "fail") {
      throw new Error(
        `neighboring placeholder comment must not hide credential: ${JSON.stringify(rPlaceholderComment.summary)}`,
      );
    }

    const tParser = join(root, "t-parser");
    mkdirSync(join(tParser, "src", "parser"), { recursive: true });
    writeFileSync(
      join(tParser, "src", "parser", "config.ts"),
      `export const OPENAI_KEY = "${fakeSk}";\n`,
    );
    const rParser = await run(tParser, join(root, "o-parser"));
    if (rParser.summary.statusHint !== "fail") {
      throw new Error(
        `production src/parser credential must FAIL: ${JSON.stringify(rParser.summary)}`,
      );
    }

    const tSpread = join(root, "t-spread");
    mkdirSync(join(tSpread, "src"), { recursive: true });
    writeFileSync(
      join(tSpread, "src", "config.ts"),
      `const config = { ...defaults, apiKey: "${fakeSk}" };\n`,
    );
    const rSpread = await run(tSpread, join(root, "o-spread"));
    if (rSpread.summary.statusHint !== "fail") {
      throw new Error(
        `spread-syntax neighbor must not hide credential: ${JSON.stringify(rSpread.summary)}`,
      );
    }

    const tWeak = join(root, "t-weak");
    mkdirSync(join(tWeak, "src"), { recursive: true });
    const weakLines = Array.from(
      { length: 50 },
      (_, i) =>
        `const api_key = "abcdefghijklmnopqrstuvwxyz${String(i).padStart(2, "0")}";`,
    ).join("\n");
    writeFileSync(join(tWeak, "src", "a-config.ts"), `${weakLines}\n`);
    writeFileSync(
      join(tWeak, "src", "z-secret.ts"),
      `export const OPENAI_KEY = "${fakeSk}";\n`,
    );
    const rWeak = await run(tWeak, join(root, "o-weak"));
    if (rWeak.summary.statusHint !== "fail") {
      throw new Error(
        `weak quota must not hide later production credential: ${JSON.stringify(rWeak.summary)} ${JSON.stringify(rWeak.embeddedFindings)}`,
      );
    }

    const tRegexp = join(root, "t-regexp");
    mkdirSync(join(tRegexp, "src"), { recursive: true });
    writeFileSync(
      join(tRegexp, "src", "config.ts"),
      `const label = new RegExp("^label$");\nexport const OPENAI_KEY = "${fakeSk}";\n`,
    );
    const rRegexp = await run(tRegexp, join(root, "o-regexp"));
    if (rRegexp.summary.statusHint !== "fail") {
      throw new Error(
        `closed RegExp constructor must not hide following credential: ${JSON.stringify(rRegexp.summary)}`,
      );
    }

    const tRegexpLit = join(root, "t-regexp-lit");
    mkdirSync(join(tRegexpLit, "src"), { recursive: true });
    writeFileSync(
      join(tRegexpLit, "src", "config.ts"),
      `const label = new RegExp(/"/);\nexport const OPENAI_KEY = "${fakeSk}";\n`,
    );
    const rRegexpLit = await run(tRegexpLit, join(root, "o-regexp-lit"));
    if (rRegexpLit.summary.statusHint !== "fail") {
      throw new Error(
        `RegExp(/"/) must not hide following credential: ${JSON.stringify(rRegexpLit.summary)}`,
      );
    }

    const tRegexpStr = join(root, "t-regexp-str");
    mkdirSync(join(tRegexpStr, "src"), { recursive: true });
    const fakeAkia = ["AKIA", "JTESTKEYNOTREAL0"].join("");
    writeFileSync(
      join(tRegexpStr, "src", "parser.ts"),
      `const re = new RegExp("\\\\)|${fakeAkia}");\n`,
    );
    const rRegexpStr = await run(tRegexpStr, join(root, "o-regexp-str"));
    if (rRegexpStr.summary.statusHint === "fail") {
      throw new Error(
        `escaped ) in RegExp string must not FAIL as production: ${JSON.stringify(rRegexpStr.summary)} ${JSON.stringify(rRegexpStr.embeddedFindings)}`,
      );
    }

    const tVault = join(root, "t-obsidian-vault");
    mkdirSync(join(tVault, "server", "utils"), { recursive: true });
    writeFileSync(
      join(tVault, "server", "utils", "ObsidianVault.js"),
      "export class ObsidianVault { constructor() { this.path = process.env.OBSIDIAN_VAULT; } }\n",
    );
    const rVault = await run(tVault, join(root, "o-obsidian-vault"));
    if (rVault.secretsManager.found) {
      throw new Error(
        `ObsidianVault must not count as a secrets manager: ${JSON.stringify(rVault.secretsManager)}`,
      );
    }
    if (rVault.summary.statusHint === "partial") {
      throw new Error(
        `ObsidianVault must not PARTIAL SEC2-M1: ${JSON.stringify(rVault.summary)}`,
      );
    }

    const tHelmComment = join(root, "t-helm-comment");
    mkdirSync(join(tHelmComment, "chart"), { recursive: true });
    writeFileSync(
      join(tHelmComment, "chart", "values.yaml"),
      "# kind: ExternalSecret\n#   name: app-secrets\nreplicaCount: 1\n",
    );
    const rHelmComment = await run(tHelmComment, join(root, "o-helm-comment"));
    if (rHelmComment.secretsManager.found) {
      throw new Error(
        `commented ExternalSecret must not count as secrets manager: ${JSON.stringify(rHelmComment.secretsManager)}`,
      );
    }
    if (rHelmComment.summary.statusHint === "partial") {
      throw new Error(
        `commented helm ExternalSecret must not PARTIAL SEC2-M1: ${JSON.stringify(rHelmComment.summary)}`,
      );
    }

    const tPriv = join(root, "t-js-private");
    mkdirSync(join(tPriv, "src"), { recursive: true });
    writeFileSync(
      join(tPriv, "src", "config.js"),
      "import * as gcp from '@google-cloud/secret-manager';\nexport class Secrets {\n  #client = new gcp.SecretManagerServiceClient();\n  get client() { return this.#client; }\n}\n",
    );
    const rPriv = await run(tPriv, join(root, "o-js-private"));
    if (!rPriv.secretsManager.found) {
      throw new Error(
        `JS private-field SecretManagerServiceClient must count: ${JSON.stringify(rPriv.secretsManager)}`,
      );
    }

    const tMd = join(root, "t-md-heading");
    mkdirSync(join(tMd, "src"), { recursive: true });
    writeFileSync(
      join(tMd, "src", "ops.md"),
      "# SecretManagerServiceClient\nRuntime credentials use this client.\n",
    );
    const rMd = await run(tMd, join(root, "o-md-heading"));
    if (!rMd.secretsManager.found) {
      throw new Error(
        `Markdown heading SecretManagerServiceClient must count: ${JSON.stringify(rMd.secretsManager)}`,
      );
    }

    console.log("aprf-auditor secrets-hygiene smoke OK");
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
}

main().catch((e) => {
  console.error(e);
  process.exit(1);
});
