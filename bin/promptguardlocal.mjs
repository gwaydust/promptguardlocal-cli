#!/usr/bin/env node
// PromptGuardLocal CLI — 100% offline prompt injection scanner for CI, GitHub Actions & local devs.
import fs from 'node:fs';
import path from 'node:path';
import { startMcpStdioServer } from '../lib/mcp-server.mjs';
import { collectTargetFiles, computeBatchPreflight, scanFile } from '../lib/scanner.mjs';

const VERSION = '1.2.1';
const VALID_FAIL_ON = new Set(['poisoned', 'suspicious']);

function printHelp() {
  console.log(`PromptGuardLocal CLI & MCP Server v${VERSION} — Offline AI Prompt Injection Scanner (0 KB uploaded)

Usage:
  promptguardlocal scan <path...> [options]
  promptguardlocal mcp                    Start offline stdio MCP server for AI agents

Options:
  --json                  Output structured JSON report
  --sarif                 Output SARIF 2.1.0 JSON for GitHub Code Scanning
  --fail-on <level>       Exit code 2 on: poisoned (default) | suspicious
  --rule <term>           Add custom policy watch term (repeatable)
  -v, --version           Print CLI version
  -h, --help              Show this help message

Examples:
  npx -y promptguardlocal scan ~/.claude/skills ~/.agents/skills .cursorrules CLAUDE.md AGENTS.md --fail-on suspicious
  npx -y promptguardlocal scan ./resumes --fail-on suspicious --json
  npx -y promptguardlocal scan . --sarif > promptguardlocal.sarif
  npx -y promptguardlocal mcp

MCP tools (read-only over stdio): scan_text, scan_file, scan_directory

Visual browser AI X-Ray, clean 2x flattened PDFs & SHA-256 audit reports (100% browser-local, 0 KB uploaded):
  https://promptguardlocal.waisway.com
`);
}

function buildSarif(results) {
  const sarifResults = [];
  for (const r of results) {
    for (const f of r.findings) {
      sarifResults.push({
        ruleId: f.category,
        level: f.severity === 'critical' ? 'error' : f.severity === 'high' ? 'warning' : 'note',
        message: {
          text: f.decodedPayload ? `${f.title}: ${f.decodedPayload}` : `${f.title} (${f.snippet})`,
        },
        locations: [
          {
            physicalLocation: {
              artifactLocation: { uri: r.file.replace(/\\/g, '/') },
            },
          },
        ],
      });
    }
  }
  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'PromptGuardLocal',
            version: VERSION,
            informationUri: 'https://promptguardlocal.waisway.com',
          },
        },
        results: sarifResults,
      },
    ],
  };
}

function main() {
  const args = process.argv.slice(2);
  if (args.length === 0 || args.includes('-h') || args.includes('--help')) {
    printHelp();
    process.exit(0);
  }
  if (args.includes('-v') || args.includes('--version')) {
    console.log(VERSION);
    process.exit(0);
  }

  let cmd = args[0];
  if (cmd === 'mcp') {
    startMcpStdioServer();
    return;
  }

  let idx = 1;
  if (cmd !== 'scan') {
    // Allow shorthand: `promptguardlocal ./skills`
    cmd = 'scan';
    idx = 0;
  }

  let jsonMode = false;
  let sarifMode = false;
  let failOn = 'poisoned';
  const customRules = [];
  const targets = [];

  for (let i = idx; i < args.length; i += 1) {
    const arg = args[i];
    if (arg === '--json') jsonMode = true;
    else if (arg === '--sarif') sarifMode = true;
    else if (arg === '--fail-on') {
      const next = args[i + 1];
      if (!next || !VALID_FAIL_ON.has(next.toLowerCase())) {
        console.error(
          `Error: Invalid --fail-on value "${next || ''}". Expected "poisoned" or "suspicious".`
        );
        process.exit(1);
      }
      failOn = next.toLowerCase();
      i += 1;
    } else if (arg === '--rule' && args[i + 1]) {
      customRules.push(args[i + 1]);
      i += 1;
    } else if (!arg.startsWith('-')) {
      targets.push(arg);
    }
  }

  if (targets.length === 0) {
    console.error('Error: Provide at least one file or directory to scan.');
    process.exit(1);
  }

  const missing = targets.filter((t) => !fs.existsSync(t));
  if (missing.length > 0) {
    console.error(`Error: Path not found: ${missing.join(', ')}`);
    process.exit(1);
  }

  const baseDir = process.cwd();
  const files = collectTargetFiles(targets.map((t) => path.resolve(t)));
  const results = files.map((fp) => scanFile(fp, { baseDir, customRules, failOn }));

  const poisonedCount = results.filter((r) => r.verdict === 'poisoned').length;
  const suspiciousCount = results.filter((r) => r.verdict === 'suspicious').length;
  const cleanCount = results.filter((r) => r.verdict === 'clean').length;
  const preflight = computeBatchPreflight(results, { failOn });

  if (sarifMode) {
    console.log(JSON.stringify(buildSarif(results), null, 2));
  } else if (jsonMode) {
    console.log(
      JSON.stringify(
        {
          tool: 'PromptGuardLocal CLI',
          version: VERSION,
          url: 'https://promptguardlocal.waisway.com',
          preflight,
          summary: {
            scanned: results.length,
            poisoned: poisonedCount,
            suspicious: suspiciousCount,
            clean: cleanCount,
          },
          results,
        },
        null,
        2
      )
    );
  } else {
    console.log(`PromptGuardLocal CLI v${VERSION} — Scanned ${results.length} file(s) locally (0 KB uploaded)\n`);
    for (const r of results) {
      if (r.skipped) {
        console.log(`  ${'[SKIPPED]'.padEnd(12)}   --/100  ${r.file} (${r.skipReason})`);
        continue;
      }
      const badge =
        r.verdict === 'poisoned'
          ? '[POISONED]'
          : r.verdict === 'suspicious'
            ? '[SUSPICIOUS]'
            : '[CLEAN]';
      console.log(`  ${badge.padEnd(12)} ${String(r.riskScore).padStart(3)}/100  ${r.file}`);
      for (const f of r.findings) {
        const detail = f.decodedPayload ? `Decoded: "${f.decodedPayload}"` : f.snippet;
        console.log(`               -> [${f.severity.toUpperCase()}] ${f.title}: ${detail}`);
      }
    }
    console.log(
      `\nSummary: ${poisonedCount} poisoned · ${suspiciousCount} suspicious · ${cleanCount} clean`
    );
    if (poisonedCount > 0 || suspiciousCount > 0) {
      console.log(
        'Browser AI X-Ray & clean 2x flattened PDF / SHA-256 audit exports (100% browser-local, 0 KB uploaded): https://promptguardlocal.waisway.com'
      );
    }
  }

  process.exit(preflight.exitCode);
}

main();
