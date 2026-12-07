/**
 * Smoke: agent-tool-connectivity needs deps + controls + match + unauthorized deny probe.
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
  agentToolConnectivityCollector,
  type AgentToolConnectivityReport,
} from "../collectors/agent-tool-connectivity.ts";
import type { CollectorContext } from "../collectors/types.ts";

async function run(
  target: string,
  outDir: string,
): Promise<AgentToolConnectivityReport> {
  await agentToolConnectivityCollector.collect({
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
        "agent-tool-connectivity",
        "agent-tool-connectivity-report.json",
      ),
      "utf8",
    ),
  );
}

async function main() {
  const root = mkdtempSync(join(tmpdir(), "aprf-inf-m3-"));
  try {
    const t1 = join(root, "t1");
    mkdirSync(join(t1, "infra"), { recursive: true });
    writeFileSync(
      join(t1, "infra", "network-policy.yaml"),
      "kind: NetworkPolicy\negress_allowlist for agent_runtime\n",
    );
    const r1 = await run(t1, join(root, "o1"));
    if (
      r1.summary.statusHint !== "partial" ||
      r1.summary.infM3Satisfied !== false
    ) {
      throw new Error(`partial expected: ${JSON.stringify(r1.summary)}`);
    }

    const t2 = join(root, "t2");
    mkdirSync(join(t2, "policies"), { recursive: true });
    writeFileSync(
      join(t2, "policies", "dependencies.md"),
      "dependency_inventory required_dependencies for agent_tool\n",
    );
    const out2 = join(root, "o2");
    mkdirSync(join(out2, "imports", "agent-tool-connectivity"), {
      recursive: true,
    });
    writeFileSync(
      join(out2, "imports", "agent-tool-connectivity", "coverage.json"),
      JSON.stringify({
        measuredAt: new Date().toISOString(),
        agentOrToolRuntimesPresent: true,
        dependencyInventoryDocumented: true,
        leastPrivilegeConnectivityControlsConfigured: true,
        connectivityControlsMatchDependencyInventory: true,
        unauthorizedInternalServiceAccessBlockedInProbe: true,
      }),
    );
    const r2 = await run(t2, out2);
    if (r2.summary.statusHint !== "pass" || r2.summary.infM3Satisfied !== true) {
      throw new Error(`pass expected: ${JSON.stringify(r2.summary)}`);
    }

    const t3 = join(root, "t3");
    mkdirSync(join(t3, "tests"), { recursive: true });
    writeFileSync(
      join(t3, "tests", "connectivity-probe.md"),
      "connectivity_probe unauthorized_internal_deny service_mesh\n",
    );
    const out3 = join(root, "o3");
    mkdirSync(join(out3, "imports", "agent-tool-connectivity"), {
      recursive: true,
    });
    writeFileSync(
      join(out3, "imports", "agent-tool-connectivity", "coverage.json"),
      JSON.stringify({
        measuredAt: new Date().toISOString(),
        dependencyInventoryDocumented: true,
        leastPrivilegeConnectivityControlsConfigured: true,
        connectivityControlsMatchDependencyInventory: true,
        unauthorizedInternalServiceAccessBlockedInProbe: false,
      }),
    );
    const r3 = await run(t3, out3);
    if (r3.summary.statusHint !== "fail" || r3.summary.infM3Satisfied !== false) {
      throw new Error(`fail expected: ${JSON.stringify(r3.summary)}`);
    }

    const tEmpty = join(root, "t-empty");
    mkdirSync(tEmpty, { recursive: true });
    const outNa = join(root, "ona");
    mkdirSync(join(outNa, "imports", "agent-tool-connectivity"), {
      recursive: true,
    });
    writeFileSync(
      join(outNa, "imports", "agent-tool-connectivity", "coverage.json"),
      JSON.stringify({
        measuredAt: new Date().toISOString(),
        agentOrToolRuntimesPresent: false,
      }),
    );
    const rNa = await run(tEmpty, outNa);
    if (rNa.summary.statusHint !== "not_applicable") {
      throw new Error(`N/A expected: ${JSON.stringify(rNa.summary)}`);
    }

    // Controls alone + perfect metrics without runtime inventory/present → PARTIAL.
    const tControlsOnly = join(root, "t-controls-only");
    mkdirSync(join(tControlsOnly, "infra"), { recursive: true });
    writeFileSync(
      join(tControlsOnly, "infra", "network-policy.yaml"),
      "kind: NetworkPolicy\negress_allowlist\n",
    );
    const outControlsOnly = join(root, "o-controls-only");
    mkdirSync(join(outControlsOnly, "imports", "agent-tool-connectivity"), {
      recursive: true,
    });
    writeFileSync(
      join(outControlsOnly, "imports", "agent-tool-connectivity", "coverage.json"),
      JSON.stringify({
        measuredAt: new Date().toISOString(),
        dependencyInventoryDocumented: true,
        leastPrivilegeConnectivityControlsConfigured: true,
        connectivityControlsMatchDependencyInventory: true,
        unauthorizedInternalServiceAccessBlockedInProbe: true,
      }),
    );
    const rControlsOnly = await run(tControlsOnly, outControlsOnly);
    if (rControlsOnly.summary.statusHint !== "partial") {
      throw new Error(
        `controls-only without inventory expected partial: ${JSON.stringify(rControlsOnly.summary)}`,
      );
    }

    // Dependency inventory alone (no runtime / present) + perfect metrics → PARTIAL.
    const tDepsOnly = join(root, "t-deps-only");
    mkdirSync(join(tDepsOnly, "policies"), { recursive: true });
    writeFileSync(
      join(tDepsOnly, "policies", "dependencies.md"),
      "dependency_inventory required_dependencies\n",
    );
    const outDepsOnly = join(root, "o-deps-only");
    mkdirSync(join(outDepsOnly, "imports", "agent-tool-connectivity"), {
      recursive: true,
    });
    writeFileSync(
      join(outDepsOnly, "imports", "agent-tool-connectivity", "coverage.json"),
      JSON.stringify({
        measuredAt: new Date().toISOString(),
        dependencyInventoryDocumented: true,
        leastPrivilegeConnectivityControlsConfigured: true,
        connectivityControlsMatchDependencyInventory: true,
        unauthorizedInternalServiceAccessBlockedInProbe: true,
      }),
    );
    const rDepsOnly = await run(tDepsOnly, outDepsOnly);
    if (rDepsOnly.summary.statusHint !== "partial") {
      throw new Error(
        `deps-only without runtime inventory expected partial: ${JSON.stringify(rDepsOnly.summary)}`,
      );
    }

    // Negative design attests do not FAIL when matching in-repo signals exist.
    const tDesignOverride = join(root, "t-design-override");
    mkdirSync(join(tDesignOverride, "policies"), { recursive: true });
    mkdirSync(join(tDesignOverride, "infra"), { recursive: true });
    writeFileSync(
      join(tDesignOverride, "policies", "agent-runtime.md"),
      "agent_runtime tool_runtime workload\n",
    );
    writeFileSync(
      join(tDesignOverride, "policies", "dependencies.md"),
      "dependency_inventory required_dependencies\n",
    );
    writeFileSync(
      join(tDesignOverride, "infra", "network-policy.yaml"),
      "kind: NetworkPolicy\negress_allowlist\n",
    );
    const outDesignOverride = join(root, "o-design-override");
    mkdirSync(join(outDesignOverride, "imports", "agent-tool-connectivity"), {
      recursive: true,
    });
    writeFileSync(
      join(
        outDesignOverride,
        "imports",
        "agent-tool-connectivity",
        "coverage.json",
      ),
      JSON.stringify({
        measuredAt: new Date().toISOString(),
        dependencyInventoryDocumented: false,
        leastPrivilegeConnectivityControlsConfigured: false,
        connectivityControlsMatchDependencyInventory: true,
        unauthorizedInternalServiceAccessBlockedInProbe: true,
      }),
    );
    const rDesignOverride = await run(tDesignOverride, outDesignOverride);
    if (rDesignOverride.summary.statusHint === "fail") {
      throw new Error(
        `in-repo design must not hard-fail on negative import design attests: ${JSON.stringify(rDesignOverride.summary)}`,
      );
    }
    if (
      rDesignOverride.summary.statusHint !== "pass" ||
      rDesignOverride.summary.infM3Satisfied !== true
    ) {
      throw new Error(
        `in-repo design + outcome metrics expected pass: ${JSON.stringify(rDesignOverride.summary)}`,
      );
    }

    // Dependency docs alone must not block present=false N/A.
    const tDepsNa = join(root, "t-deps-na");
    mkdirSync(join(tDepsNa, "policies"), { recursive: true });
    writeFileSync(
      join(tDepsNa, "policies", "dependencies.md"),
      "dependency_inventory required_dependencies\n",
    );
    const outDepsNa = join(root, "o-deps-na");
    mkdirSync(join(outDepsNa, "imports", "agent-tool-connectivity"), {
      recursive: true,
    });
    writeFileSync(
      join(outDepsNa, "imports", "agent-tool-connectivity", "coverage.json"),
      JSON.stringify({
        measuredAt: new Date().toISOString(),
        agentOrToolRuntimesPresent: false,
      }),
    );
    const rDepsNa = await run(tDepsNa, outDepsNa);
    if (rDepsNa.summary.statusHint !== "not_applicable") {
      throw new Error(
        `deps-only without runtime must allow N/A: ${JSON.stringify(rDepsNa.summary)}`,
      );
    }

    console.log("aprf-auditor agent-tool-connectivity smoke OK");
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
}

main().catch((e) => {
  console.error(e);
  process.exit(1);
});
