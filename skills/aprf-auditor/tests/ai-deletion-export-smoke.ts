/**
 * Smoke: ai-deletion-export needs AI-scoped procedure + within-SLA timed test.
 */
import {
  mkdtempSync,
  mkdirSync,
  readFileSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  aiDeletionExportCollector,
  type AiDeletionExportReport,
} from "../collectors/ai-deletion-export.ts";
import type { CollectorContext } from "../collectors/types.ts";

function readReport(outDir: string): AiDeletionExportReport {
  return JSON.parse(
    readFileSync(
      join(
        outDir,
        "imports",
        "ai-deletion-export",
        "ai-deletion-export-report.json",
      ),
      "utf8",
    ),
  ) as AiDeletionExportReport;
}

async function main() {
  const targetDir = mkdtempSync(join(tmpdir(), "aprf-prim2del-t-"));
  const outEmpty = mkdtempSync(join(tmpdir(), "aprf-prim2del-o-"));
  const baseCtx: CollectorContext = {
    targetPath: targetDir,
    outputDir: outEmpty,
    assessedAt: new Date(),
    live: false,
    maxFiles: 200,
  };

  await aiDeletionExportCollector.collect(baseCtx);
  const r0 = readReport(outEmpty);
  if (r0.summary.statusHint !== "not_applicable") {
    throw new Error(`expected not_applicable, got ${r0.summary.statusHint}`);
  }

  mkdirSync(join(targetDir, "privacy"), { recursive: true });
  writeFileSync(
    join(targetDir, "privacy", "ai-deletion-export-runbook.md"),
    `
# Tenant deletion / export

Covers AI memory (conversation memory, durable memory, vector store) and
AI logs (prompt logs, model logs).

## SLA
Deletion completes within 72 hours.

## Test
Sample tenant purge records completion time.
`,
    "utf8",
  );

  const out1 = mkdtempSync(join(tmpdir(), "aprf-prim2del-1-"));
  await aiDeletionExportCollector.collect({
    ...baseCtx,
    outputDir: out1,
  });
  const r1 = readReport(out1);
  if (
    r1.summary.statusHint !== "partial" ||
    !r1.summary.procedureSignalsPresent
  ) {
    throw new Error(`expected partial, got ${JSON.stringify(r1.summary)}`);
  }

  const out2 = mkdtempSync(join(tmpdir(), "aprf-prim2del-2-"));
  mkdirSync(join(out2, "imports", "ai-deletion-export"), { recursive: true });
  writeFileSync(
    join(out2, "imports", "ai-deletion-export", "test.json"),
    JSON.stringify({
      measuredAt: new Date().toISOString(),
      ageDays: 2,
      procedureCoversAiMemory: true,
      procedureCoversAiLogs: true,
      sampleTestCompleted: true,
      completedWithinSla: true,
      measuredDurationSeconds: 3600,
    }),
    "utf8",
  );
  await aiDeletionExportCollector.collect({
    ...baseCtx,
    outputDir: out2,
  });
  const r2 = readReport(out2);
  if (r2.summary.statusHint !== "pass" || r2.summary.priM2Satisfied !== true) {
    throw new Error(`expected pass, got ${JSON.stringify(r2.summary)}`);
  }

  const out3 = mkdtempSync(join(tmpdir(), "aprf-prim2del-3-"));
  mkdirSync(join(out3, "imports", "ai-deletion-export"), { recursive: true });
  writeFileSync(
    join(out3, "imports", "ai-deletion-export", "test.json"),
    JSON.stringify({
      measuredAt: new Date().toISOString(),
      procedureCoversAiMemory: true,
      procedureCoversAiLogs: true,
      sampleTestCompleted: true,
      completedWithinSla: false,
      measuredDurationSeconds: 999999,
    }),
    "utf8",
  );
  await aiDeletionExportCollector.collect({
    ...baseCtx,
    outputDir: out3,
  });
  const r3 = readReport(out3);
  if (r3.summary.statusHint !== "fail") {
    throw new Error(`expected fail on SLA miss, got ${r3.summary.statusHint}`);
  }

  const tExport = mkdtempSync(join(tmpdir(), "aprf-prim2del-export-"));
  mkdirSync(join(tExport, "src"), { recursive: true });
  writeFileSync(
    join(tExport, "src", "app.ts"),
    `export function deletePdf(id: string) {\n  return id;\n}\nconst store = "in-memory vector store";\n`,
    "utf8",
  );
  const outExport = mkdtempSync(join(tmpdir(), "aprf-prim2del-export-o-"));
  await aiDeletionExportCollector.collect({
    ...baseCtx,
    targetPath: tExport,
    outputDir: outExport,
  });
  const rExport = readReport(outExport);
  if (rExport.summary.statusHint === "partial") {
    throw new Error(
      `JS export / generic delete must not PARTIAL PRI-M2: ${JSON.stringify(rExport)}`,
    );
  }

  const tLogs = mkdtempSync(join(tmpdir(), "aprf-prim2del-logs-"));
  mkdirSync(join(tLogs, "privacy"), { recursive: true });
  writeFileSync(
    join(tLogs, "privacy", "retention.md"),
    "Delete AI logs for the selected user.\n",
    "utf8",
  );
  const outLogs = mkdtempSync(join(tmpdir(), "aprf-prim2del-logs-o-"));
  await aiDeletionExportCollector.collect({
    ...baseCtx,
    targetPath: tLogs,
    outputDir: outLogs,
  });
  const rLogs = readReport(outLogs);
  if (rLogs.summary.statusHint === "not_applicable") {
    throw new Error(
      `Delete AI logs in privacy/retention.md must not be N/A: ${JSON.stringify(rLogs)}`,
    );
  }
  if (!rLogs.signals.procedure.found) {
    throw new Error(
      `Delete AI logs must count as a procedure: ${JSON.stringify(rLogs)}`,
    );
  }

  const tDelMem = mkdtempSync(join(tmpdir(), "aprf-prim2del-mem-"));
  mkdirSync(join(tDelMem, "privacy"), { recursive: true });
  writeFileSync(
    join(tDelMem, "privacy", "retention.md"),
    "Delete AI memory for the selected user.\n",
    "utf8",
  );
  const outDelMem = mkdtempSync(join(tmpdir(), "aprf-prim2del-mem-o-"));
  await aiDeletionExportCollector.collect({
    ...baseCtx,
    targetPath: tDelMem,
    outputDir: outDelMem,
  });
  const rDelMem = readReport(outDelMem);
  if (!rDelMem.signals.procedure.found) {
    throw new Error(
      `Delete AI memory must count as a procedure: ${JSON.stringify(rDelMem)}`,
    );
  }

  const tExportAiLogs = mkdtempSync(join(tmpdir(), "aprf-prim2del-xai-"));
  mkdirSync(join(tExportAiLogs, "privacy"), { recursive: true });
  writeFileSync(
    join(tExportAiLogs, "privacy", "retention.md"),
    "Export AI logs for the selected user.\n",
    "utf8",
  );
  const outExportAiLogs = mkdtempSync(join(tmpdir(), "aprf-prim2del-xai-o-"));
  await aiDeletionExportCollector.collect({
    ...baseCtx,
    targetPath: tExportAiLogs,
    outputDir: outExportAiLogs,
  });
  const rExportAiLogs = readReport(outExportAiLogs);
  if (!rExportAiLogs.signals.procedure.found) {
    throw new Error(
      `Export AI logs must count as a procedure: ${JSON.stringify(rExportAiLogs)}`,
    );
  }

  const tExportMem = mkdtempSync(join(tmpdir(), "aprf-prim2del-xmem-"));
  mkdirSync(join(tExportMem, "privacy"), { recursive: true });
  writeFileSync(
    join(tExportMem, "privacy", "retention.md"),
    "Export AI memory for the selected user.\n",
    "utf8",
  );
  const outExportMem = mkdtempSync(join(tmpdir(), "aprf-prim2del-xmem-o-"));
  await aiDeletionExportCollector.collect({
    ...baseCtx,
    targetPath: tExportMem,
    outputDir: outExportMem,
  });
  const rExportMem = readReport(outExportMem);
  if (!rExportMem.signals.procedure.found) {
    throw new Error(
      `Export AI memory must count as a procedure: ${JSON.stringify(rExportMem)}`,
    );
  }

  const tPromptLogs = mkdtempSync(join(tmpdir(), "aprf-prim2del-plog-"));
  mkdirSync(join(tPromptLogs, "src"), { recursive: true });
  writeFileSync(
    join(tPromptLogs, "src", "retention.py"),
    "prompt logs are retained for 30 days\n",
    "utf8",
  );
  const outPromptLogs = mkdtempSync(join(tmpdir(), "aprf-prim2del-plog-o-"));
  await aiDeletionExportCollector.collect({
    ...baseCtx,
    targetPath: tPromptLogs,
    outputDir: outPromptLogs,
  });
  const rPromptLogs = readReport(outPromptLogs);
  if (rPromptLogs.summary.statusHint === "not_applicable") {
    throw new Error(
      `prompt logs scope must not be N/A: ${JSON.stringify(rPromptLogs)}`,
    );
  }

  const tRetention = mkdtempSync(join(tmpdir(), "aprf-prim2del-ret-"));
  mkdirSync(join(tRetention, "privacy"), { recursive: true });
  writeFileSync(
    join(tRetention, "privacy", "retention.md"),
    "AI logs retention: 30 days.\n",
    "utf8",
  );
  const outRetention = mkdtempSync(join(tmpdir(), "aprf-prim2del-ret-o-"));
  await aiDeletionExportCollector.collect({
    ...baseCtx,
    targetPath: tRetention,
    outputDir: outRetention,
  });
  const rRetention = readReport(outRetention);
  if (rRetention.summary.statusHint === "not_applicable") {
    throw new Error(
      `AI logs retention must not be N/A: ${JSON.stringify(rRetention)}`,
    );
  }
  if (!rRetention.signals.aiLogScope.found) {
    throw new Error(
      `AI logs retention must set log scope: ${JSON.stringify(rRetention)}`,
    );
  }

  const tChat = mkdtempSync(join(tmpdir(), "aprf-prim2del-chat-"));
  mkdirSync(join(tChat, "privacy"), { recursive: true });
  writeFileSync(
    join(tChat, "privacy", "purge-chat-history.md"),
    "Remove old records after user requests it.\n",
    "utf8",
  );
  const outChat = mkdtempSync(join(tmpdir(), "aprf-prim2del-chat-o-"));
  await aiDeletionExportCollector.collect({
    ...baseCtx,
    targetPath: tChat,
    outputDir: outChat,
  });
  const rChat = readReport(outChat);
  if (rChat.summary.statusHint === "not_applicable") {
    throw new Error(
      `purge-chat-history.md must not be N/A: ${JSON.stringify(rChat)}`,
    );
  }

  const tJsAiLogs = mkdtempSync(join(tmpdir(), "aprf-prim2del-jsai-"));
  mkdirSync(join(tJsAiLogs, "src"), { recursive: true });
  writeFileSync(
    join(tJsAiLogs, "src", "app.ts"),
    `export const message = "AI logs";\n`,
    "utf8",
  );
  const outJsAiLogs = mkdtempSync(join(tmpdir(), "aprf-prim2del-jsai-o-"));
  await aiDeletionExportCollector.collect({
    ...baseCtx,
    targetPath: tJsAiLogs,
    outputDir: outJsAiLogs,
  });
  const rJsAiLogs = readReport(outJsAiLogs);
  if (rJsAiLogs.signals.procedure.found) {
    throw new Error(
      `JS module export must not count as a deletion procedure: ${JSON.stringify(rJsAiLogs)}`,
    );
  }

  const tIsolated = mkdtempSync(join(tmpdir(), "aprf-prim2del-isol-"));
  mkdirSync(join(tIsolated, "src"), { recursive: true });
  writeFileSync(
    join(tIsolated, "src", "app.ts"),
    `const message = "AI logs";\n`,
    "utf8",
  );
  const outIsolated = mkdtempSync(join(tmpdir(), "aprf-prim2del-isol-o-"));
  await aiDeletionExportCollector.collect({
    ...baseCtx,
    targetPath: tIsolated,
    outputDir: outIsolated,
  });
  const rIsolated = readReport(outIsolated);
  if (rIsolated.summary.statusHint !== "not_applicable") {
    throw new Error(
      `isolated "AI logs" string must stay N/A: ${JSON.stringify(rIsolated)}`,
    );
  }

  const tReexport = mkdtempSync(join(tmpdir(), "aprf-prim2del-reex-"));
  mkdirSync(join(tReexport, "src"), { recursive: true });
  writeFileSync(
    join(tReexport, "src", "index.ts"),
    `export * from './ai-logs.js';\nexport { flush } from './ai-logs.js';\n`,
    "utf8",
  );
  const outReexport = mkdtempSync(join(tmpdir(), "aprf-prim2del-reex-o-"));
  await aiDeletionExportCollector.collect({
    ...baseCtx,
    targetPath: tReexport,
    outputDir: outReexport,
  });
  const rReexport = readReport(outReexport);
  if (rReexport.signals.procedure.found) {
    throw new Error(
      `JS re-export of ai-logs must not count as a deletion procedure: ${JSON.stringify(rReexport)}`,
    );
  }

  const tToolLogs = mkdtempSync(join(tmpdir(), "aprf-prim2del-tool-"));
  mkdirSync(join(tToolLogs, "src"), { recursive: true });
  writeFileSync(
    join(tToolLogs, "src", "app.py"),
    "tool logs are written to /var/log/app.log\n",
    "utf8",
  );
  const outToolLogs = mkdtempSync(join(tmpdir(), "aprf-prim2del-tool-o-"));
  await aiDeletionExportCollector.collect({
    ...baseCtx,
    targetPath: tToolLogs,
    outputDir: outToolLogs,
  });
  const rToolLogs = readReport(outToolLogs);
  if (rToolLogs.summary.statusHint !== "not_applicable") {
    throw new Error(
      `generic tool logs must stay N/A: ${JSON.stringify(rToolLogs)}`,
    );
  }

  const tChatHistory = mkdtempSync(join(tmpdir(), "aprf-prim2del-hist-"));
  mkdirSync(join(tChatHistory, "src"), { recursive: true });
  writeFileSync(
    join(tChatHistory, "src", "app.py"),
    "chat_history = []\n",
    "utf8",
  );
  const outChatHistory = mkdtempSync(join(tmpdir(), "aprf-prim2del-hist-o-"));
  await aiDeletionExportCollector.collect({
    ...baseCtx,
    targetPath: tChatHistory,
    outputDir: outChatHistory,
  });
  const rChatHistory = readReport(outChatHistory);
  if (rChatHistory.summary.statusHint === "partial") {
    throw new Error(
      `chat_history must not PARTIAL PRI-M2: ${JSON.stringify(rChatHistory)}`,
    );
  }

  const tDumps = mkdtempSync(join(tmpdir(), "aprf-prim2del-dumps-"));
  mkdirSync(join(tDumps, "src"), { recursive: true });
  writeFileSync(
    join(tDumps, "src", "app.py"),
    "chat_history = []\npayload = json.dumps(chat_history)\n",
    "utf8",
  );
  const outDumps = mkdtempSync(join(tmpdir(), "aprf-prim2del-dumps-o-"));
  await aiDeletionExportCollector.collect({
    ...baseCtx,
    targetPath: tDumps,
    outputDir: outDumps,
  });
  const rDumps = readReport(outDumps);
  if (rDumps.summary.statusHint === "partial") {
    throw new Error(
      `json.dumps of chat_history must not PARTIAL PRI-M2: ${JSON.stringify(rDumps)}`,
    );
  }

  const tFileHist = mkdtempSync(join(tmpdir(), "aprf-prim2del-filehist-"));
  mkdirSync(join(tFileHist, "src"), { recursive: true });
  writeFileSync(
    join(tFileHist, "src", "memory.py"),
    'chat_history = json.loads(Path("history.json").read_text())\nPath("history.json").write_text(json.dumps(chat_history))\n',
    "utf8",
  );
  const outFileHist = mkdtempSync(join(tmpdir(), "aprf-prim2del-filehist-o-"));
  await aiDeletionExportCollector.collect({
    ...baseCtx,
    targetPath: tFileHist,
    outputDir: outFileHist,
  });
  const rFileHist = readReport(outFileHist);
  if (rFileHist.summary.statusHint === "not_applicable") {
    throw new Error(
      `file-backed json.loads chat_history must stay in PRI-M2 scope: ${JSON.stringify(rFileHist)}`,
    );
  }

  const tReadBytes = mkdtempSync(join(tmpdir(), "aprf-prim2del-readbytes-"));
  mkdirSync(join(tReadBytes, "src"), { recursive: true });
  writeFileSync(
    join(tReadBytes, "src", "app.py"),
    'chat_history = json.loads(Path("history.json").read_bytes())\n',
    "utf8",
  );
  const outReadBytes = mkdtempSync(join(tmpdir(), "aprf-prim2del-readbytes-o-"));
  await aiDeletionExportCollector.collect({
    ...baseCtx,
    targetPath: tReadBytes,
    outputDir: outReadBytes,
  });
  const rReadBytes = readReport(outReadBytes);
  if (rReadBytes.summary.statusHint === "not_applicable") {
    throw new Error(
      `json.loads of read_bytes() chat_history must stay in PRI-M2 scope: ${JSON.stringify(rReadBytes)}`,
    );
  }

  const tPathOnly = mkdtempSync(join(tmpdir(), "aprf-prim2del-pathonly-"));
  mkdirSync(join(tPathOnly, "src"), { recursive: true });
  writeFileSync(
    join(tPathOnly, "src", "app.py"),
    'chat_history = json.loads(request.body)\nconfig_path = Path("config.json")\n',
    "utf8",
  );
  const outPathOnly = mkdtempSync(join(tmpdir(), "aprf-prim2del-pathonly-o-"));
  await aiDeletionExportCollector.collect({
    ...baseCtx,
    targetPath: tPathOnly,
    outputDir: outPathOnly,
  });
  const rPathOnly = readReport(outPathOnly);
  if (rPathOnly.summary.statusHint === "partial") {
    throw new Error(
      `json.loads of request.body plus Path() must not PARTIAL PRI-M2: ${JSON.stringify(rPathOnly)}`,
    );
  }

  const tHistStore = mkdtempSync(join(tmpdir(), "aprf-prim2del-histstore-"));
  mkdirSync(join(tHistStore, "src"), { recursive: true });
  writeFileSync(
    join(tHistStore, "src", "memory.py"),
    "chat_history = db.load_history(user_id)\ndb.save_history(user_id, chat_history)\n",
    "utf8",
  );
  const outHistStore = mkdtempSync(join(tmpdir(), "aprf-prim2del-histstore-o-"));
  await aiDeletionExportCollector.collect({
    ...baseCtx,
    targetPath: tHistStore,
    outputDir: outHistStore,
  });
  const rHistStore = readReport(outHistStore);
  if (rHistStore.summary.statusHint === "not_applicable") {
    throw new Error(
      `stored chat_history must stay in PRI-M2 scope: ${JSON.stringify(rHistStore)}`,
    );
  }

  const tHistPhrase = mkdtempSync(join(tmpdir(), "aprf-prim2del-histphrase-"));
  mkdirSync(join(tHistPhrase, "src"), { recursive: true });
  writeFileSync(
    join(tHistPhrase, "src", "memory.py"),
    "chat history is stored in the database\n",
    "utf8",
  );
  const outHistPhrase = mkdtempSync(join(tmpdir(), "aprf-prim2del-histphrase-o-"));
  await aiDeletionExportCollector.collect({
    ...baseCtx,
    targetPath: tHistPhrase,
    outputDir: outHistPhrase,
  });
  const rHistPhrase = readReport(outHistPhrase);
  if (rHistPhrase.summary.statusHint === "not_applicable") {
    throw new Error(
      `spaced chat history with storage must stay in PRI-M2 scope: ${JSON.stringify(rHistPhrase)}`,
    );
  }

  const tHistJson = mkdtempSync(join(tmpdir(), "aprf-prim2del-histjson-"));
  mkdirSync(join(tHistJson, "src"), { recursive: true });
  writeFileSync(
    join(tHistJson, "src", "memory.py"),
    'import json\nwith open("history.json") as f:\n    chat_history = json.load(f)\nwith open("history.json", "w") as f:\n    json.dump(chat_history, f)\n',
    "utf8",
  );
  const outHistJson = mkdtempSync(join(tmpdir(), "aprf-prim2del-histjson-o-"));
  await aiDeletionExportCollector.collect({
    ...baseCtx,
    targetPath: tHistJson,
    outputDir: outHistJson,
  });
  const rHistJson = readReport(outHistJson);
  if (rHistJson.summary.statusHint === "not_applicable") {
    throw new Error(
      `json.load/dump chat_history must stay in PRI-M2 scope: ${JSON.stringify(rHistJson)}`,
    );
  }

  console.log("ai-deletion-export smoke OK");
}

main().catch((e) => {
  console.error(e);
  process.exit(1);
});
