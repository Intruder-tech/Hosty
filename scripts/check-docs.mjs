#!/usr/bin/env node
// Documentation integrity check. Run: node scripts/check-docs.mjs
// Verifies required docs exist, approved ADRs are recorded, progress.md covers
// every phase, relative Markdown links resolve, and no obvious secrets are present.
// Exits 1 on any failure. No dependencies.

import { readFileSync, readdirSync, statSync, existsSync } from 'node:fs';
import { join, dirname, resolve, relative } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const errors = [];
const fail = (msg) => errors.push(msg);

const REQUIRED_DOCS = [
  'PRODUCT', 'ARCHITECTURE', 'SECURITY', 'DATABASE', 'API', 'AI_ENGINE',
  'WORKFLOWS', 'MODULES', 'FRONTEND', 'BILLING', 'INFRASTRUCTURE', 'ROADMAP',
  'IMPLEMENTATION_STATUS', 'DECISIONS', 'THREAT_MODEL',
].map((n) => `docs/${n}.md`);
const REQUIRED_ROOT = ['CLAUDE.md', 'README.md', 'progress.md'];

const read = (rel) => readFileSync(join(root, rel), 'utf8');

// 1. Required files exist and are non-trivial.
for (const rel of [...REQUIRED_ROOT, ...REQUIRED_DOCS]) {
  const abs = join(root, rel);
  if (!existsSync(abs)) { fail(`missing required file: ${rel}`); continue; }
  if (read(rel).trim().length < 200) fail(`file too short to be meaningful: ${rel}`);
}

// 2. All ten approved ADRs recorded as Approved.
if (existsSync(join(root, 'docs/DECISIONS.md'))) {
  const decisions = read('docs/DECISIONS.md');
  for (let i = 1; i <= 10; i++) {
    const id = `ADR-${String(i).padStart(3, '0')}`;
    const row = decisions.split('\n').find((l) => l.includes(`| ${id} |`));
    if (!row) fail(`DECISIONS.md: ${id} not recorded`);
    else if (!/\|\s*Approved\s*\|/.test(row)) fail(`DECISIONS.md: ${id} not marked Approved`);
  }
}

// 3. progress.md covers phases 0-10 and has a valid "Last updated" date.
if (existsSync(join(root, 'progress.md'))) {
  const progress = read('progress.md');
  for (let p = 0; p <= 10; p++) {
    if (!new RegExp(`^\\|\\s*${p}\\s*\\|`, 'm').test(progress)) fail(`progress.md: phase ${p} row missing`);
  }
  const m = progress.match(/Last updated:\s*(\d{4}-\d{2}-\d{2})/);
  if (!m || Number.isNaN(Date.parse(m[1]))) fail('progress.md: missing or invalid "Last updated: YYYY-MM-DD"');
}

// Collect repository text files (skip VCS, deps, build output).
const SKIP_DIRS = new Set(['.git', 'node_modules', '.next', 'dist', 'build', 'coverage', '.venv', '.claude']);
const TEXT_EXT = /\.(md|mjs|js|ts|tsx|json|ya?ml|go|py|sql|toml|env\.example|txt|sh)$|^\.git(ignore|attributes)$/;
function walk(dir, out = []) {
  for (const name of readdirSync(dir)) {
    const abs = join(dir, name);
    if (statSync(abs).isDirectory()) { if (!SKIP_DIRS.has(name)) walk(abs, out); }
    else if (TEXT_EXT.test(name)) out.push(abs);
  }
  return out;
}
const files = walk(root);

// 4. Relative Markdown links resolve.
const LINK = /\[[^\]]*\]\(([^)\s]+)\)/g;
for (const abs of files.filter((f) => f.endsWith('.md'))) {
  const text = readFileSync(abs, 'utf8');
  for (const [, target] of text.matchAll(LINK)) {
    if (/^(https?:|mailto:|#)/.test(target)) continue;
    const path = target.split('#')[0];
    if (path && !existsSync(resolve(dirname(abs), path))) {
      fail(`broken link in ${relative(root, abs)}: ${target}`);
    }
  }
}

// 5. Obvious secret patterns.
const SECRET_PATTERNS = [
  [/-----BEGIN [A-Z ]*PRIVATE KEY-----/, 'private key block'],
  [/\bAKIA[0-9A-Z]{16}\b/, 'AWS access key id'],
  [/\bgh[pousr]_[A-Za-z0-9]{36,}\b/, 'GitHub token'],
  [/\bsk-[A-Za-z0-9_-]{32,}\b/, 'API secret key'],
  [/\bxox[abposr]-[A-Za-z0-9-]{10,}\b/, 'Slack token'],
  [/postgres(ql)?:\/\/[^:\s/]+:(?!\$\{)[^@\s]+@/, 'database URL with password', /_test\.go$/],
];
const self = fileURLToPath(import.meta.url);
for (const abs of files) {
  if (abs === self) continue;
  const text = readFileSync(abs, 'utf8');
  // Optional third element: file pattern exempt from that rule (e.g. test
  // fixtures with dummy credentials). Compose-style ${VAR} placeholders are
  // excluded by the regex itself.
  for (const [re, label, exempt] of SECRET_PATTERNS) {
    if (exempt && exempt.test(abs)) continue;
    if (re.test(text)) fail(`possible secret (${label}) in ${relative(root, abs)}`);
  }
}

if (errors.length) {
  console.error(`check-docs: ${errors.length} problem(s)`);
  for (const e of errors) console.error(`  - ${e}`);
  process.exit(1);
}
console.log(`check-docs: OK (${REQUIRED_ROOT.length + REQUIRED_DOCS.length} required files, ${files.length} files scanned)`);
