'use strict';

const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const { originProblem, parseToml } = require('./cli.js');

const CLI = path.join(__dirname, 'cli.js');
const FOOTER = /ackly\.app|buy\.stripe\.com/;

function makeRepo(t, files) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'shopify-jan1-audit-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  for (const [rel, content] of Object.entries(files)) {
    const abs = path.join(dir, rel);
    fs.mkdirSync(path.dirname(abs), { recursive: true });
    fs.writeFileSync(abs, content, 'utf8');
  }
  return dir;
}

function runCli(args, options = {}) {
  const res = spawnSync(options.executable ? CLI : process.execPath, options.executable ? args : [CLI, ...args], {
    encoding: 'utf8',
    env: { ...process.env, NO_COLOR: '1' },
    ...options.spawn,
  });
  return { status: res.status, stdout: res.stdout || '', stderr: res.stderr || '' };
}

function runJson(dir, extra = []) {
  const r = runCli([dir, '--json', ...extra]);
  assert.equal(r.stderr, '');
  const json = JSON.parse(r.stdout);
  return { ...r, json };
}

function findLine(text, needle) {
  const idx = text.split('\n').findIndex((l) => l.includes(needle));
  assert.ok(idx >= 0, `fixture missing expected line: ${needle}`);
  return idx + 1;
}

function byCode(json, code) {
  return json.findings.filter((f) => f.code === code);
}

function minimalToml(extraLines = []) {
  return [
    'client_id = "test-app"',
    'application_url = "https://app.example.com"',
    'embedded = true',
    '',
    '[access_scopes]',
    'scopes = "write_products"',
    '',
    '[network_access]',
    'allowed_sources = ["https://api.example.com"]',
    '',
    '[webhooks]',
    'api_version = "2026-10"',
    '',
    '[[webhooks.subscriptions]]',
    'compliance_topics = ["customers/data_request", "customers/redact", "shop/redact"]',
    'uri = "/webhooks"',
    ...extraLines,
    '',
  ].join('\n');
}

function tomlWithOrigins(count) {
  const origins = Array.from({ length: count }, (_, i) => `  "https://s${i}.example.com",`);
  return [
    'client_id = "origins-app"',
    'application_url = "https://app.example.com"',
    '',
    '[access_scopes]',
    'scopes = "write_products"',
    '',
    '[network_access]',
    'allowed_sources = [',
    ...origins,
    ']',
    '',
    '[webhooks]',
    'api_version = "2026-10"',
    '',
    '[[webhooks.subscriptions]]',
    'compliance_topics = ["customers/data_request", "customers/redact", "shop/redact"]',
    'uri = "/webhooks"',
    '',
  ].join('\n');
}

function brokenRepoFiles() {
  const origins = ['  "https://api.example.com",'];
  for (let i = 1; i <= 28; i++) origins.push(`  "https://svc${i}.example.com",`);
  origins.push(
    '  "http://insecure.example.com",',
    '  "*",',
    '  "https://*.cdn.example.com",',
    '  "wss://socket.example.com",'
  );

  const toml = [
    'client_id = "broken-app"',
    'application_url = "https://app.example.com"',
    'embedded = true',
    '',
    '[access_scopes]',
    'scopes = "write_products,write_themes"',
    'use_legacy_install_flow = true',
    '',
    '[auth]',
    'redirect_urls = ["https://app.example.com/auth/callback"]',
    '',
    '[network_access]',
    'allowed_sources = [',
    ...origins,
    ']',
    '',
    '[webhooks]',
    'api_version = "2025-10"',
    '',
    '[[webhooks.subscriptions]]',
    'topics = ["app/uninstalled"]',
    'uri = "/webhooks"',
    '',
  ].join('\n');

  const prisma = [
    'generator client {',
    '  provider = "prisma-client-js"',
    '}',
    '',
    'datasource db {',
    '  provider = "postgresql"',
    '  url      = env("DATABASE_URL")',
    '}',
    '',
    'model Session {',
    '  id            String   @id',
    '  shop          String',
    '  state         String',
    '  isOnline      Boolean  @default(false)',
    '  accessToken   String',
    '  scope         String?',
    '  expires       DateTime?',
    '  createdAt     DateTime @default(now())',
    '  updatedAt     DateTime @updatedAt',
    '}',
    '',
  ].join('\n');

  const widget = [
    'export async function load() {',
    '  const res = await fetch("http://api.example.com/widget");',
    '  return res.json();',
    '}',
    '',
  ].join('\n');

  const race = [
    'import { unauthenticated } from "shopify-app";',
    '',
    'export async function getAdmin(shop) {',
    '  const { admin } = await unauthenticated.admin(shop);',
    '  return admin;',
    '}',
    '',
  ].join('\n');

  const gadget = [
    'import { Client } from "@gadget-client/my-app";',
    'export const GADGET_API = "https://api.gadget.app/v1/orders";',
    'export const DOCS = "https://gadget.dev/docs";',
    'const legacy = require("gadget-server");',
    '',
  ].join('\n');

  const offline = [
    'export async function saveOffline(prisma, shop, token) {',
    '  await prisma.session.upsert({',
    '    where: { id: `offline_${shop}` },',
    '    update: { accessToken: token, isOnline: false },',
    '    create: {',
    '      id: `offline_${shop}`,',
    '      shop,',
    '      isOnline: false,',
    '      accessToken: token,',
    '    },',
    '  });',
    '}',
    '',
  ].join('\n');

  const pkg = JSON.stringify(
    {
      name: 'broken-shopify-app',
      private: true,
      dependencies: {
        'shopify-app': '1.0.0',
        '@gadget-client/my-app': '^1.2.0',
      },
    },
    null,
    2
  ) + '\n';

  return {
    'shopify.app.toml': toml,
    'prisma/schema.prisma': prisma,
    'extensions/theme-app-extension/blocks/widget.js': widget,
    'app/shopify.server.js': race,
    'app/gadget-client.js': gadget,
    'app/offline-session.js': offline,
    'package.json': pkg,
    'node_modules/ignored/index.js':
      'import "@gadget-client/ignored";\nfetch("http://ignored.example.com");\nunauthenticated.admin("x");\nconst s = { isOnline: false };\nprisma.session.upsert({ isOnline: false, accessToken });\n',
    'dist/ignored.js': 'import "gadget-server";\nfetch("http://dist.example.com");\nunauthenticated.admin("x");\n',
    'extensions/theme-app-extension/dist/ignored.js': 'fetch("http://ignored.ext.example.com");\n',
  };
}

function cleanRepoFiles() {
  const toml = [
    'client_id = "clean-app"',
    'name = "Clean App"',
    'application_url = "https://app.example.com"',
    'embedded = true',
    '',
    '[access_scopes]',
    'scopes = "write_products"',
    'use_legacy_install_flow = false',
    '',
    '[auth]',
    'redirect_urls = ["https://app.example.com/auth/callback"]',
    '',
    '[network_access]',
    'allowed_sources = [',
    '  "https://api.example.com",',
    '  "https://*.cdn.example.com",',
    '  "wss://socket.example.com",',
    ']',
    '',
    '[webhooks]',
    'api_version = "2026-10"',
    '',
    '[[webhooks.subscriptions]]',
    'compliance_topics = ["customers/data_request", "customers/redact", "shop/redact"]',
    'uri = "/webhooks"',
    '',
    '[[webhooks.subscriptions]]',
    'topics = ["app/uninstalled"]',
    'uri = "/webhooks"',
    '',
  ].join('\n');

  const prisma = [
    'datasource db {',
    '  provider = "postgresql"',
    '  url      = env("DATABASE_URL")',
    '}',
    '',
    'model Session {',
    '  id                 String    @id',
    '  shop               String',
    '  state              String',
    '  isOnline           Boolean   @default(false)',
    '  accessToken        String',
    '  refreshToken       String?',
    '  refreshTokenExpires DateTime?',
    '  expires            DateTime?',
    '}',
    '',
  ].join('\n');

  const server = [
    'import { unauthenticated } from "shopify-app";',
    '',
    'async function withRefreshLock(shop, fn) {',
    '  return advisoryLock(`token-refresh:${shop}`, fn);',
    '}',
    '',
    'export async function getAdmin(shop) {',
    '  return withRefreshLock(shop, async () => {',
    '    const { admin } = await unauthenticated.admin(shop);',
    '    return admin;',
    '  });',
    '}',
    '',
  ].join('\n');

  const offline = [
    'export function buildOfflineSession(shop, token) {',
    '  return {',
    '    id: `offline_${shop}`,',
    '    shop,',
    '    isOnline: false,',
    '    accessToken: token.accessToken,',
    '    refreshToken: token.refreshToken,',
    '    refreshTokenExpires: token.refreshTokenExpires,',
    '  };',
    '}',
    '',
    'export async function saveOffline(prisma, session) {',
    '  await prisma.session.upsert({',
    '    where: { id: session.id },',
    '    update: session,',
    '    create: session,',
    '  });',
    '}',
    '',
  ].join('\n');

  const widget = [
    'export async function load() {',
    '  const res = await fetch("https://api.example.com/widget");',
    '  return res.json();',
    '}',
    '',
  ].join('\n');

  const pkg = JSON.stringify(
    {
      name: 'clean-shopify-app',
      private: true,
      dependencies: { 'shopify-app': '1.0.0' },
    },
    null,
    2
  ) + '\n';

  return {
    'shopify.app.toml': toml,
    'prisma/schema.prisma': prisma,
    'app/shopify.server.js': server,
    'app/offline-session.js': offline,
    'extensions/theme-app-extension/blocks/widget.js': widget,
    'package.json': pkg,
    'node_modules/whatever/index.js':
      'unauthenticated.admin("x");\nfetch("http://bad.example.com");\nimport "@gadget-client/x";\n',
  };
}

test('TOML parser and origin validation unit cases', () => {
  assert.equal(originProblem('https://api.example.com'), null);
  assert.equal(originProblem('https://*.cdn.example.com'), null);
  assert.equal(originProblem('wss://socket.example.com'), null);
  assert.match(originProblem('*'), /wildcard|bare/i);
  assert.match(originProblem('http://api.example.com'), /insecure/i);
  assert.match(originProblem('ws://socket.example.com'), /insecure/i);
  assert.match(originProblem('https://api.example.com/widget.js'), /path/i);
  assert.match(originProblem('https://localhost'), /localhost/i);
  assert.match(originProblem('https://api.myshopify.com'), /Shopify domains/i);

  const doc = parseToml([
    'client_id = "x"',
    '[network_access]',
    'allowed_sources = [',
    '  "https://a.example.com", # inline comment',
    '  "wss://b.example.com",',
    ']',
    '[webhooks]',
    'api_version = "2026-10"',
    '[[webhooks.subscriptions]]',
    'compliance_topics = ["customers/data_request", "customers/redact", "shop/redact"]',
    'uri = "/webhooks"',
  ].join('\n'));
  assert.equal(doc.value.client_id, 'x');
  assert.deepEqual(doc.value.network_access.allowed_sources, ['https://a.example.com', 'wss://b.example.com']);
  assert.equal(doc.value.webhooks.api_version, '2026-10');
  assert.equal(doc.value.webhooks.subscriptions.length, 1);
  assert.equal(doc.lines.get('webhooks.api_version'), 8);
  assert.equal(doc.lines.get('webhooks.subscriptions[0].uri'), 11);
});

test('broken repo: every check flags, JSON shape, skips ignored dirs', (t) => {
  const files = brokenRepoFiles();
  const dir = makeRepo(t, files);
  const { status, json } = runJson(dir);

  assert.equal(status, 1);
  assert.equal(json.tool, 'shopify-jan1-audit');
  assert.equal(json.version, '1.0.1');
  assert.equal(json.summary.exitCode, 1);
  assert.equal(json.summary.filesScanned, 4);
  assert.equal(json.summary.hasExtensionsDir, true);
  assert.deepEqual(json.summary.tomlFiles, ['shopify.app.toml']);
  assert.deepEqual(json.summary.prismaSchemas, ['prisma/schema.prisma']);
  assert.equal(json.summary.checks.length, 6);
  for (const check of json.summary.checks) {
    assert.ok(check.fail > 0, `expected FAIL findings for check ${check.id}`);
  }
  assert.equal(json.summary.fail, json.findings.filter((f) => f.severity === 'FAIL').length);
  assert.equal(json.summary.warn, json.findings.filter((f) => f.severity === 'WARN').length);
  assert.equal(json.summary.pass, json.findings.filter((f) => f.severity === 'PASS').length);
  for (const f of json.findings) {
    assert.ok(['FAIL', 'WARN', 'PASS'].includes(f.severity));
    assert.ok(f.check && f.code && f.title);
    assert.ok(!f.file || (!f.file.includes('node_modules') && !f.file.includes('dist/')), `ignored dir leaked: ${f.file}`);
  }

  const toml = files['shopify.app.toml'];
  const legacy = byCode(json, 'TOML_LEGACY_INSTALL_FLOW');
  assert.equal(legacy.length, 1);
  assert.equal(legacy[0].severity, 'WARN');
  assert.equal(legacy[0].file, 'shopify.app.toml');
  assert.equal(legacy[0].line, findLine(toml, 'use_legacy_install_flow = true'));

  const version = byCode(json, 'TOML_WEBHOOK_API_VERSION_UNSUPPORTED');
  assert.equal(version.length, 1);
  assert.equal(version[0].severity, 'FAIL');
  assert.match(version[0].title, /2025-10/);
  assert.equal(version[0].line, findLine(toml, 'api_version = "2025-10"'));

  const gdpr = byCode(json, 'TOML_GDPR_WEBHOOKS_MISSING');
  assert.equal(gdpr.length, 1);
  assert.equal(gdpr[0].severity, 'FAIL');
  assert.match(gdpr[0].detail, /customers\/data_request/);
  assert.match(gdpr[0].detail, /shop\/redact/);

  const limit = byCode(json, 'TOML_ALLOWED_SOURCES_LIMIT');
  assert.equal(limit.length, 1);
  assert.equal(limit[0].severity, 'FAIL');
  assert.match(limit[0].title, /33 origins declared.*30/);
  assert.equal(limit[0].line, findLine(toml, 'allowed_sources = ['));

  const invalid = byCode(json, 'TOML_ALLOWED_SOURCES_INVALID');
  assert.equal(invalid.length, 2);
  assert.ok(invalid.every((f) => f.severity === 'FAIL'));
  assert.ok(invalid.some((f) => f.title.includes('http://insecure.example.com') && /insecure scheme/i.test(f.detail)));
  assert.ok(invalid.some((f) => f.title.includes('"*"') && /bare "\*"/i.test(f.detail)));
  assert.ok(!invalid.some((f) => f.title.includes('*.cdn.example.com')));
  assert.ok(!invalid.some((f) => f.title.includes('wss://socket.example.com')));
  assert.equal(byCode(json, 'TOML_NETWORK_ACCESS_MISSING').length, 0);
  assert.equal(byCode(json, 'TOML_WEBHOOK_API_VERSION_EXPIRING').length, 0);

  const race = byCode(json, 'CODE_UNAUTHENTICATED_ADMIN_RACE');
  assert.equal(race.length, 1);
  assert.equal(race[0].severity, 'FAIL');
  assert.equal(race[0].file, 'app/shopify.server.js');
  assert.equal(race[0].line, findLine(files['app/shopify.server.js'], 'unauthenticated.admin(shop)'));
  assert.match(race[0].detail, /Shopify\/shopify-app-js#3583/);
  assert.match(race[0].ref, /Shopify\/shopify-app-js\/issues\/3583/);

  const prismaFail = byCode(json, 'PRISMA_SESSION_MISSING_REFRESH_COLUMNS');
  assert.equal(prismaFail.length, 1);
  assert.equal(prismaFail[0].severity, 'FAIL');
  assert.equal(prismaFail[0].file, 'prisma/schema.prisma');
  assert.equal(prismaFail[0].line, findLine(files['prisma/schema.prisma'], 'model Session {'));
  assert.match(prismaFail[0].title, /refreshToken and refreshTokenExpires/);
  assert.match(prismaFail[0].detail, /expiring offline tokens/i);

  const offlineWrite = byCode(json, 'CODE_OFFLINE_SESSION_WRITE_MISSING_REFRESH');
  assert.equal(offlineWrite.length, 1);
  assert.equal(offlineWrite[0].severity, 'FAIL');
  assert.equal(offlineWrite[0].file, 'app/offline-session.js');
  assert.equal(offlineWrite[0].line, findLine(files['app/offline-session.js'], 'prisma.session.upsert({'));

  const gadgetPkgs = byCode(json, 'CODE_GADGET_PACKAGE');
  assert.ok(gadgetPkgs.length >= 3);
  assert.ok(gadgetPkgs.every((f) => f.severity === 'FAIL' && f.deadline === '2027-03-31'));
  assert.ok(gadgetPkgs.some((f) => f.file === 'app/gadget-client.js' && f.line === 1 && /@gadget-client\/my-app/.test(f.title)));
  assert.ok(gadgetPkgs.some((f) => f.file === 'app/gadget-client.js' && f.line === 4 && /gadget-server/.test(f.title)));
  assert.ok(gadgetPkgs.some((f) => f.file === 'package.json' && /@gadget-client\/my-app/.test(f.title)));

  const gadgetApp = byCode(json, 'CODE_GADGET_APP_URL');
  assert.equal(gadgetApp.length, 1);
  assert.equal(gadgetApp[0].file, 'app/gadget-client.js');
  assert.equal(gadgetApp[0].line, 2);
  assert.match(gadgetApp[0].detail, /31 Mar 2027/);

  const gadgetDomain = byCode(json, 'CODE_GADGET_DOMAIN');
  assert.equal(gadgetDomain.length, 1);
  assert.equal(gadgetDomain[0].file, 'app/gadget-client.js');
  assert.equal(gadgetDomain[0].line, 3);

  const extHttp = byCode(json, 'EXT_INSECURE_HTTP_FETCH');
  assert.equal(extHttp.length, 1);
  assert.equal(extHttp[0].severity, 'FAIL');
  assert.equal(extHttp[0].file, 'extensions/theme-app-extension/blocks/widget.js');
  assert.equal(extHttp[0].line, findLine(files['extensions/theme-app-extension/blocks/widget.js'], 'fetch("http://api.example.com/widget")'));
  assert.match(extHttp[0].detail, /allowed_sources/);
});

test('broken repo: --md report has exact file:line refs and --md exit code 1', (t) => {
  const files = brokenRepoFiles();
  const dir = makeRepo(t, files);
  const { status, json } = runJson(dir);
  const mdRun = runCli([dir, '--md']);
  assert.equal(mdRun.status, 1);
  assert.equal(mdRun.stderr, '');
  const md = mdRun.stdout;

  assert.match(md, /^# Shopify Jan 1 2027 Compliance Audit/);
  assert.match(md, /## Summary by check/);
  assert.match(md, /## Deadlines/);
  assert.match(md, new RegExp(`## Blocking findings \\(FAIL: ${json.summary.fail}\\)`));
  assert.match(md, /Exit code 1/);
  assert.ok(md.includes(`shopify.app.toml:${findLine(files['shopify.app.toml'], 'api_version = "2025-10"')}`));
  assert.ok(md.includes(`shopify.app.toml:${findLine(files['shopify.app.toml'], 'allowed_sources = [')}`));
  assert.ok(md.includes(`prisma/schema.prisma:${findLine(files['prisma/schema.prisma'], 'model Session {')}`));
  assert.ok(md.includes(`app/shopify.server.js:${findLine(files['app/shopify.server.js'], 'unauthenticated.admin(shop)')}`));
  assert.ok(md.includes(`extensions/theme-app-extension/blocks/widget.js:${findLine(files['extensions/theme-app-extension/blocks/widget.js'], 'fetch("http://api.example.com/widget")')}`));
  assert.ok(md.includes('Shopify/shopify-app-js#3583'));
  assert.ok(md.includes('31 Mar 2027'));
  assert.ok(md.includes('8 Dec 2026 (in force)'));
  assert.ok(!md.includes('\x1b['));
  assert.ok(!md.includes('node_modules'));

  const termRun = runCli([dir]);
  assert.equal(termRun.status, 1);
  assert.equal(termRun.stderr, '');
  assert.match(termRun.stdout, /FAIL \(/);
  assert.match(termRun.stdout, /Summary: \d+ FAIL, \d+ WARN, \d+ PASS -> exit 1/);
  assert.match(termRun.stdout, /Shopify\/shopify-app-js#3583/);
  assert.ok(termRun.stdout.includes(`shopify.app.toml:${findLine(files['shopify.app.toml'], 'api_version = "2025-10"')}`));
  assert.ok(!termRun.stdout.includes('\x1b['));
});

test('clean compliant repo: exit 0, zero FAIL and zero WARN, all checks pass', (t) => {
  const files = cleanRepoFiles();
  const dir = makeRepo(t, files);
  const { status, json } = runJson(dir);

  assert.equal(status, 0);
  assert.equal(json.summary.exitCode, 0);
  assert.equal(json.summary.fail, 0);
  assert.equal(json.summary.warn, 0);
  assert.equal(json.summary.filesScanned, 3);
  assert.equal(json.summary.hasExtensionsDir, true);
  for (const check of json.summary.checks) {
    assert.equal(check.fail, 0, `${check.id} should have no FAIL`);
    assert.equal(check.warn, 0, `${check.id} should have no WARN`);
    assert.ok(check.pass > 0, `${check.id} should have PASS evidence`);
  }

  assert.equal(byCode(json, 'TOML_WEBHOOK_API_VERSION_OK').length, 1);
  assert.equal(byCode(json, 'TOML_ALLOWED_SOURCES_OK').length, 1);
  assert.equal(byCode(json, 'TOML_GDPR_WEBHOOKS_OK').length, 1);
  assert.equal(byCode(json, 'PRISMA_SESSION_REFRESH_COLUMNS_OK').length, 1);
  assert.equal(byCode(json, 'CODE_REFRESH_COORDINATED').length, 1);
  assert.equal(byCode(json, 'CODEBASE_NO_GADGET_EXPOSURE').length, 1);
  assert.equal(byCode(json, 'EXT_NO_INSECURE_HTTP_FETCH').length, 1);
  assert.ok(byCode(json, 'CODE_OFFLINE_SESSION_WRITE_HAS_REFRESH').length >= 1 || byCode(json, 'CODE_OFFLINE_SESSION_LITERAL_HAS_REFRESH').length >= 1);

  const term = runCli([dir]);
  assert.equal(term.status, 0);
  assert.equal(term.stderr, '');
  assert.match(term.stdout, /Summary: 0 FAIL, 0 WARN, \d+ PASS -> exit 0 \(clean\)/);
  assert.ok(!term.stdout.includes('\x1b['));

  const mdRun = runCli([dir, '--md']);
  assert.equal(mdRun.status, 0);
  assert.match(mdRun.stdout, /CLEAN: 0 blocking findings/);
  assert.match(mdRun.stdout, /No blocking findings\./);
  assert.match(mdRun.stdout, /Exit code 0/);
  assert.ok(!mdRun.stdout.includes('node_modules'));
});

test('custom app without extensions: missing allowed_sources is WARN, warnings still exit 0', (t) => {
  const toml = [
    'client_id = "custom-app"',
    'application_url = "https://custom.example.com"',
    '',
    '[access_scopes]',
    'scopes = "read_orders"',
    'use_legacy_install_flow = true',
    '',
    '[webhooks]',
    'api_version = "2026-01"',
    '',
    '[[webhooks.subscriptions]]',
    'compliance_topics = ["customers/data_request", "customers/redact", "shop/redact"]',
    'uri = "/webhooks"',
    '',
  ].join('\n');
  const dir = makeRepo(t, { 'shopify.app.toml': toml });
  const { status, json } = runJson(dir);

  assert.equal(status, 0);
  assert.equal(json.summary.fail, 0);
  assert.equal(json.summary.warn, 3);

  const legacy = byCode(json, 'TOML_LEGACY_INSTALL_FLOW');
  assert.equal(legacy.length, 1);
  assert.equal(legacy[0].severity, 'WARN');

  const version = byCode(json, 'TOML_WEBHOOK_API_VERSION_EXPIRING');
  assert.equal(version.length, 1);
  assert.equal(version[0].severity, 'WARN');
  assert.match(version[0].title, /16 Jan 2027/);
  assert.equal(version[0].line, findLine(toml, 'api_version = "2026-01"'));

  const net = byCode(json, 'TOML_NETWORK_ACCESS_MISSING');
  assert.equal(net.length, 1);
  assert.equal(net[0].severity, 'WARN');
  assert.match(net[0].detail, /no extensions\/ directory/i);

  assert.equal(byCode(json, 'EXT_NO_EXTENSIONS_DIR').length, 1);
  assert.equal(byCode(json, 'TOML_GDPR_WEBHOOKS_OK').length, 1);
});

test('extensions/ directory turns missing allowed_sources into FAIL', (t) => {
  const toml = [
    'client_id = "storefront-app"',
    'application_url = "https://app.example.com"',
    '',
    '[access_scopes]',
    'scopes = "write_products"',
    '',
    '[webhooks]',
    'api_version = "2026-10"',
    '',
    '[[webhooks.subscriptions]]',
    'compliance_topics = ["customers/data_request", "customers/redact", "shop/redact"]',
    'uri = "/webhooks"',
    '',
  ].join('\n');
  const dir = makeRepo(t, {
    'shopify.app.toml': toml,
    'extensions/checkout-ui/src/index.js': 'export const ok = true;\n',
  });
  const { status, json } = runJson(dir);

  assert.equal(status, 1);
  assert.equal(json.summary.fail, 1);
  const net = byCode(json, 'TOML_NETWORK_ACCESS_MISSING');
  assert.equal(net.length, 1);
  assert.equal(net[0].severity, 'FAIL');
  assert.match(net[0].detail, /extensions\/ directory/);
  assert.equal(net[0].line, 1);
});

test('allowed_sources boundary: 30 origins pass, 31 origins hard fail', (t) => {
  const okDir = makeRepo(t, { 'shopify.app.toml': tomlWithOrigins(30) });
  const ok = runJson(okDir);
  assert.equal(ok.status, 0);
  assert.equal(ok.json.summary.fail, 0);
  assert.equal(byCode(ok.json, 'TOML_ALLOWED_SOURCES_OK').length, 1);
  assert.match(byCode(ok.json, 'TOML_ALLOWED_SOURCES_OK')[0].title, /30 of 30 origins/);
  assert.equal(byCode(ok.json, 'TOML_ALLOWED_SOURCES_LIMIT').length, 0);

  const badDir = makeRepo(t, { 'shopify.app.toml': tomlWithOrigins(31) });
  const bad = runJson(badDir);
  assert.equal(bad.status, 1);
  const limit = byCode(bad.json, 'TOML_ALLOWED_SOURCES_LIMIT');
  assert.equal(limit.length, 1);
  assert.equal(limit[0].severity, 'FAIL');
  assert.match(limit[0].title, /31 origins declared.*30/);
});

test('TOML parse error is reported with file:line and exit 1', (t) => {
  const toml = 'client_id = "x"\n[webhooks\napi_version = "2026-10"\n';
  const dir = makeRepo(t, { 'shopify.app.toml': toml });
  const { status, json } = runJson(dir);
  assert.equal(status, 1);
  const parse = byCode(json, 'TOML_PARSE_ERROR');
  assert.equal(parse.length, 1);
  assert.equal(parse[0].severity, 'FAIL');
  assert.equal(parse[0].file, 'shopify.app.toml');
  assert.equal(parse[0].line, 2);
  assert.ok(json.findings.every((f) => !(f.file === 'shopify.app.toml' && f.check === 'toml-network-access' && f.severity === 'FAIL')));
});

test('Prisma Session missing one column reports that column; no Session model warns', (t) => {
  const oneCol = [
    'datasource db {',
    '  provider = "postgresql"',
    '  url      = env("DATABASE_URL")',
    '}',
    '',
    'model Session {',
    '  id           String  @id',
    '  shop         String',
    '  accessToken  String',
    '  refreshToken String?',
    '}',
    '',
  ].join('\n');
  const dir1 = makeRepo(t, { 'shopify.app.toml': minimalToml(), 'prisma/schema.prisma': oneCol });
  const r1 = runJson(dir1);
  assert.equal(r1.status, 1);
  const fail1 = byCode(r1.json, 'PRISMA_SESSION_MISSING_REFRESH_COLUMNS');
  assert.equal(fail1.length, 1);
  assert.match(fail1[0].title, /refreshTokenExpires/);
  assert.doesNotMatch(fail1[0].title, /refreshToken and/);

  const noModel = 'model User {\n  id String @id\n}\n';
  const dir2 = makeRepo(t, { 'shopify.app.toml': minimalToml(), 'prisma/schema.prisma': noModel });
  const r2 = runJson(dir2);
  assert.equal(r2.status, 0);
  assert.equal(byCode(r2.json, 'PRISMA_SESSION_MODEL_MISSING').length, 1);
  assert.equal(byCode(r2.json, 'PRISMA_SESSION_MODEL_MISSING')[0].severity, 'WARN');
});

test('refresh race coordination window, comments and strings are handled', (t) => {
  const locked = [
    'export async function getAdmin(shop) {',
    '  return singleFlight.run(`refresh:${shop}`, () => unauthenticated.admin(shop));',
    '}',
    '',
  ].join('\n');
  const mutexed = [
    'export async function getAdmin(shop) {',
    '  const release = await mutex.acquire(`shop:${shop}`);',
    '  try {',
    '    return await unauthenticated.admin(shop);',
    '  } finally {',
    '    release();',
    '  }',
    '}',
    '',
  ].join('\n');
  const commentedLock = [
    '// mutex advisory lock single-flight',
    'export async function getAdmin(shop) {',
    '  return unauthenticated.admin(shop);',
    '}',
    '',
  ].join('\n');
  const bare = [
    'export async function getAdmin(shop) {',
    '  const { admin } = await unauthenticated.admin(shop);',
    '  return admin;',
    '}',
    '',
  ].join('\n');
  const inert = [
    '// unauthenticated.admin(shop)',
    '/* unauthenticated.admin(shop) */',
    'export const s = "unauthenticated.admin(shop)";',
    '',
  ].join('\n');

  const dir = makeRepo(t, {
    'shopify.app.toml': minimalToml(),
    'app/locked.js': locked,
    'app/mutexed.js': mutexed,
    'app/commented-lock.js': commentedLock,
    'app/bare.js': bare,
    'app/inert.js': inert,
  });
  const { status, json } = runJson(dir);
  assert.equal(status, 1);
  const race = byCode(json, 'CODE_UNAUTHENTICATED_ADMIN_RACE');
  assert.equal(race.length, 2);
  assert.ok(race.some((f) => f.file === 'app/commented-lock.js' && f.line === 3));
  assert.ok(race.some((f) => f.file === 'app/bare.js' && f.line === 2));
  assert.ok(!race.some((f) => f.file === 'app/locked.js' || f.file === 'app/mutexed.js' || f.file === 'app/inert.js'));
});

test('extension http check: direct fetch, axios, constants, multiline, comments, namespaces, non-extension', (t) => {
  const dir = makeRepo(t, {
    'shopify.app.toml': minimalToml(),
    'extensions/theme/blocks/ok.js': 'export const load = () => fetch("https://api.example.com/ok");\n',
    'extensions/theme/blocks/comment.js':
      '// fetch("http://commented.example.com")\n/* fetch("http://blocked.example.com") */\nexport const x = 1;\n',
    'extensions/theme/blocks/axios.js': 'export const load = () => axios.get("http://axios.example.com/data");\n',
    'extensions/theme/blocks/const.js': 'const API = "http://const.example.com";\nexport const load = () => fetch(API);\n',
    'extensions/theme/blocks/multi.js':
      'export function multi() {\n  return fetch(\n    "http://multi.example.com/x"\n  );\n}\n',
    'extensions/theme/blocks/beacon.js': 'export const ping = (p) => navigator.sendBeacon("http://beacon.example.com/x", p);\n',
    'extensions/theme/blocks/svg.jsx': 'export const Svg = () => <svg xmlns="http://www.w3.org/2000/svg" />;\n',
    'app/non-extension.js': 'export const load = () => fetch("http://backend.example.com/data");\n',
  });
  const { status, json } = runJson(dir);
  assert.equal(status, 1);
  const hits = byCode(json, 'EXT_INSECURE_HTTP_FETCH');
  assert.equal(hits.length, 4);
  assert.ok(hits.every((f) => f.severity === 'FAIL' && f.check === 'storefront-http'));
  const byFile = Object.fromEntries(hits.map((f) => [f.file, f]));
  assert.equal(byFile['extensions/theme/blocks/axios.js'].line, 1);
  assert.equal(byFile['extensions/theme/blocks/const.js'].line, 1);
  assert.equal(byFile['extensions/theme/blocks/multi.js'].line, 3);
  assert.equal(byFile['extensions/theme/blocks/beacon.js'].line, 1);
  assert.ok(!hits.some((f) => f.file.includes('ok.js') || f.file.includes('comment.js') || f.file.includes('svg.jsx') || f.file.includes('non-extension.js')));
});

test('commented Gadget references do not trigger findings', (t) => {
  const dir = makeRepo(t, {
    'shopify.app.toml': minimalToml(),
    'app/commented.js':
      '// import { Client } from "@gadget-client/fake";\n/* const url = "https://api.gadget.app/x"; */\nexport const ok = true;\n',
  });
  const { status, json } = runJson(dir);
  assert.equal(status, 0);
  assert.equal(byCode(json, 'CODEBASE_NO_GADGET_EXPOSURE').length, 1);
  assert.equal(byCode(json, 'CODE_GADGET_PACKAGE').length, 0);
  assert.equal(byCode(json, 'CODE_GADGET_APP_URL').length, 0);
});

test('scans ts/tsx/mjs/cjs files and skips .git and build directories', (t) => {
  const dir = makeRepo(t, {
    'shopify.app.toml': minimalToml(),
    'app/a.ts': 'export const f = async (s) => unauthenticated.admin(s);\n',
    'app/b.tsx': 'import { Client } from "@gadget-client/ui";\nexport const C = () => <div />;\n',
    'app/c.mjs': 'export const u = "https://api.gadget.app/v1";\n',
    'extensions/ui/d.mjs': 'export const load = () => fetch("http://mjs.example.com");\n',
    'extensions/ui/e.cjs': 'module.exports = () => fetch("https://ok.example.com");\n',
    '.git/ignored.js': 'import "@gadget-client/git";\n',
    'build/ignored.js': 'unauthenticated.admin("x");\nconst s = { isOnline: false };\n',
  });
  const { status, json } = runJson(dir);
  assert.equal(status, 1);
  assert.equal(json.summary.filesScanned, 5);
  assert.equal(byCode(json, 'CODE_UNAUTHENTICATED_ADMIN_RACE').length, 1);
  assert.equal(byCode(json, 'CODE_UNAUTHENTICATED_ADMIN_RACE')[0].file, 'app/a.ts');
  assert.equal(byCode(json, 'CODE_GADGET_PACKAGE').length, 1);
  assert.equal(byCode(json, 'CODE_GADGET_PACKAGE')[0].file, 'app/b.tsx');
  assert.equal(byCode(json, 'CODE_GADGET_APP_URL').length, 1);
  assert.equal(byCode(json, 'EXT_INSECURE_HTTP_FETCH').length, 1);
  assert.equal(byCode(json, 'EXT_INSECURE_HTTP_FETCH')[0].file, 'extensions/ui/d.mjs');
  assert.ok(json.findings.every((f) => !f.file || (!f.file.startsWith('.git/') && !f.file.startsWith('build/'))));
});

test('legacy privacy_compliance URLs warn and 2026-04 api_version passes', (t) => {
  const toml = [
    'client_id = "legacy-gdpr"',
    'application_url = "https://app.example.com"',
    '',
    '[access_scopes]',
    'scopes = "read_products"',
    '',
    '[network_access]',
    'allowed_sources = ["https://api.example.com"]',
    '',
    '[webhooks]',
    'api_version = "2026-04"',
    '',
    '[webhooks.privacy_compliance]',
    'customer_data_request_url = "https://app.example.com/privacy/data"',
    'customer_deletion_url = "https://app.example.com/privacy/customer"',
    'shop_deletion_url = "https://app.example.com/privacy/shop"',
    '',
  ].join('\n');
  const dir = makeRepo(t, { 'shopify.app.toml': toml });
  const { status, json } = runJson(dir);
  assert.equal(status, 0);
  const legacy = byCode(json, 'TOML_GDPR_WEBHOOKS_LEGACY');
  assert.equal(legacy.length, 1);
  assert.equal(legacy[0].severity, 'WARN');
  assert.equal(byCode(json, 'TOML_WEBHOOK_API_VERSION_OK').length, 1);
  assert.equal(json.summary.fail, 0);
});

test('CLI flags, usage errors and package metadata', (t) => {
  const dir = makeRepo(t, { 'shopify.app.toml': minimalToml() });
  const filePath = path.join(dir, 'not-a-dir.txt');
  fs.writeFileSync(filePath, 'x');

  const help = runCli(['--help']);
  assert.equal(help.status, 0);
  assert.match(help.stdout, /Usage: shopify-jan1-audit <repo-dir>/);
  assert.equal(help.stderr, '');

  const version = runCli(['--version']);
  assert.equal(version.status, 0);
  assert.equal(version.stdout.trim(), '1.0.1');

  const directly = runCli(['--version'], { executable: true });
  assert.equal(directly.status, 0);
  assert.equal(directly.stdout.trim(), '1.0.1');
  assert.ok((fs.statSync(CLI).mode & 0o111) !== 0, 'cli.js should be executable');

  const noTarget = runCli([]);
  assert.equal(noTarget.status, 2);
  assert.match(noTarget.stderr, /missing target directory/);

  const missing = runCli(['/definitely/not/a/real/path-shopify-audit']);
  assert.equal(missing.status, 2);
  assert.match(missing.stderr, /target not found/);

  const notDir = runCli([filePath]);
  assert.equal(notDir.status, 2);
  assert.match(notDir.stderr, /not a directory/);

  const unknown = runCli([dir, '--bogus']);
  assert.equal(unknown.status, 2);
  assert.match(unknown.stderr, /Unknown option: --bogus/);

  const both = runCli([dir, '--json', '--md']);
  assert.equal(both.status, 2);
  assert.match(both.stderr, /either --json or --md/);

  const flagFirst = runCli(['--json', dir]);
  assert.equal(flagFirst.status, 0);
  assert.doesNotThrow(() => JSON.parse(flagFirst.stdout));

  const pkg = JSON.parse(fs.readFileSync(path.join(__dirname, 'package.json'), 'utf8'));
  assert.equal(pkg.bin['shopify-jan1-audit'], './cli.js');
  assert.equal(pkg.scripts.test, 'node test.js');
  assert.ok(!pkg.dependencies || Object.keys(pkg.dependencies).length === 0);
  assert.ok(!pkg.devDependencies || Object.keys(pkg.devDependencies).length === 0);
});

test('Pub/Sub and EventBridge webhook URIs are valid, ftp:// still fails', (t) => {
  const toml = minimalToml([
    '',
    '[[webhooks.subscriptions]]',
    'topics = ["orders/create"]',
    'uri = "pubsub://my-gcp-project:my-topic"',
    '',
    '[[webhooks.subscriptions]]',
    'topics = ["products/update"]',
    'uri = "arn:aws:events:us-east-1::event-source/aws.partner/shopify.com/1/src"',
  ]);
  const r = runJson(makeRepo(t, { 'shopify.app.toml': toml }));
  assert.equal(byCode(r.json, 'TOML_WEBHOOK_SUBSCRIPTION_URI').length, 0);
  assert.equal(r.status, 0);
  const bad = runJson(makeRepo(t, { 'shopify.app.toml': minimalToml(['', '[[webhooks.subscriptions]]', 'topics = ["orders/create"]', 'uri = "ftp://x.example.com"']) }));
  assert.equal(byCode(bad.json, 'TOML_WEBHOOK_SUBSCRIPTION_URI').length, 1);
});

test('Gadget-hosted URLs in shopify.app.toml are flagged; gadget.app identifiers are not', (t) => {
  const toml = minimalToml().replace('https://app.example.com', 'https://my-app.gadget.app');
  const r = runJson(makeRepo(t, { 'shopify.app.toml': toml }));
  const hits = byCode(r.json, 'TOML_GADGET_APP_URL');
  assert.equal(hits.length, 1);
  assert.equal(hits[0].line, 2);
  assert.equal(r.status, 1);
  const commented = runJson(makeRepo(t, { 'shopify.app.toml': minimalToml(['# old: https://my-app.gadget.app']) }));
  assert.equal(byCode(commented.json, 'TOML_GADGET_APP_URL').length, 0);
  const ident = runJson(makeRepo(t, { 'shopify.app.toml': minimalToml(), 'app/x.js': 'export const v = this.gadget.app.name;\n' }));
  assert.equal(byCode(ident.json, 'CODE_GADGET_APP_URL').length, 0);
  const real = runJson(makeRepo(t, { 'shopify.app.toml': minimalToml(), 'app/x.js': 'fetch("https://my-app.gadget.app/api");\n' }));
  assert.equal(byCode(real.json, 'CODE_GADGET_APP_URL').length, 1);
});

test('Prisma multi-file schema: Session in prisma/schema/*.prisma is checked once', (t) => {
  const dir = makeRepo(t, {
    'shopify.app.toml': minimalToml(),
    'prisma/schema/base.prisma': 'datasource db {\n  provider = "postgresql"\n  url = env("DATABASE_URL")\n}\n',
    'prisma/schema/session.prisma': 'model Session {\n  id String @id\n  accessToken String\n}\n',
  });
  const r = runJson(dir);
  assert.equal(byCode(r.json, 'PRISMA_SESSION_MISSING_REFRESH_COLUMNS').length, 1);
  assert.equal(byCode(r.json, 'PRISMA_SESSION_MODEL_MISSING').length, 0);
});

test('theme extension .liquid inline scripts are scanned for http:// fetch', (t) => {
  const dir = makeRepo(t, {
    'shopify.app.toml': minimalToml(),
    'extensions/theme/blocks/widget.liquid': '<div>Don\'t panic</div>\n<script>\n  fetch("http://api.example.com/x");\n</script>\n',
  });
  const r = runJson(dir);
  const hits = byCode(r.json, 'EXT_INSECURE_HTTP_FETCH');
  assert.equal(hits.length, 1);
  assert.equal(hits[0].line, 3);
});

test('fix kit footer: last line of terminal output on FAIL or WARN, never in --json, --md or clean runs', (t) => {
  const fail = makeRepo(t, { 'shopify.app.toml': minimalToml().replace('2026-10', '2025-10') });
  const warn = makeRepo(t, { 'shopify.app.toml': minimalToml().replace('2026-10', '2026-01') });
  const clean = makeRepo(t, { 'shopify.app.toml': minimalToml() });

  for (const [dir, status] of [[fail, 1], [warn, 0]]) {
    const text = runCli([dir]);
    assert.equal(text.status, status);
    assert.match(text.stdout.trimEnd().split('\n').at(-1), /https:\/\/ackly\.app\/compliance\/#kit$/);
    assert.match(text.stdout, /2026-12-08 network_access enforced on deploys \| 2027-01-01/);
    assert.equal(text.stdout.match(/ackly\.app/g).length, 1);

    const { stdout, json } = runJson(dir);
    assert.ok(json.summary.fail + json.summary.warn > 0);
    assert.equal(stdout, JSON.stringify(json, null, 2) + '\n');
    assert.doesNotMatch(stdout, FOOTER);
    assert.doesNotMatch(runCli([dir, '--md']).stdout, FOOTER);
  }
  const r = runCli([clean]);
  assert.match(r.stdout, /0 FAIL, 0 WARN/);
  assert.doesNotMatch(r.stdout, FOOTER);
});

test('README and SKILL.md: no long dashes, no unregistered npm package name, skill frontmatter present', () => {
  for (const f of ['README.md', 'SKILL.md']) {
    const text = fs.readFileSync(path.join(__dirname, f), 'utf8');
    assert.doesNotMatch(text, /[\u2013\u2014]/);
    assert.doesNotMatch(text, /npx (--?\S+ )*shopify-jan1-audit/);
    assert.match(text, /npx (--?\S+ )*github:stephanet88\/shopify-jan1-audit/);
  }
  assert.match(fs.readFileSync(path.join(__dirname, 'SKILL.md'), 'utf8'), /^---\nname: shopify-jan1-audit\ndescription: .+\n---\n/);
});
