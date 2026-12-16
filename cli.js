#!/usr/bin/env node
'use strict';

const fs = require('fs');
const path = require('path');

const VERSION = '1.0.1';
const MAX_ORIGINS = 30;
const LATEST_API_VERSION = '2026-10';
const GDPR_TOPICS = ['customers/data_request', 'customers/redact', 'shop/redact'];
const CODE_EXTS = new Set(['.js', '.ts', '.jsx', '.tsx', '.mjs', '.cjs', '.mts', '.cts']);
const GADGET_HOST_RE = /(?:\/\/|['"`@])((?:[a-z0-9-]+\.)*gadget\.app)\b/i;
// Shopify webhook URIs: HTTPS, relative path, Google Pub/Sub or Amazon EventBridge ARN.
const WEBHOOK_URI_RE = /^(?:https:\/\/|\/|pubsub:\/\/[^:\s]+:\S+$|arn:aws:events:)/i;
const SKIP_DIRS = new Set(['node_modules', '.git', 'dist', 'build', '.next', '.turbo', 'coverage']);
const TOML_NAME_RE = /^shopify\.app.*\.toml$/;
const NON_NETWORK_NAMESPACE_HOSTS = new Set([
  'www.w3.org',
  'schemas.xmlsoap.org',
  'ns.adobe.com',
  'purl.org',
  'xmlns.com',
]);

const CHECKS = [
  { id: 'toml-config', name: 'TOML config: install flow, webhook API version, GDPR topics' },
  { id: 'toml-network-access', name: 'TOML [network_access] allowed_sources' },
  { id: 'refresh-race', name: 'Offline token refresh race (#3583)' },
  { id: 'offline-sessions', name: 'Offline sessions and Prisma refresh token columns' },
  { id: 'gadget-exposure', name: 'Gadget.dev shutdown exposure' },
  { id: 'storefront-http', name: 'Storefront extension insecure HTTP calls' },
];

const USAGE = `Usage: shopify-jan1-audit <repo-dir> [--md | --json]

Runs static checks for Shopify 2027 app compliance blockers:
  1. TOML config: legacy install flow, webhook api_version, GDPR topics
  2. TOML network_access allowed_sources (HTTPS/WSS, 30-origin cap)
  3. unauthenticated.admin refresh race (Shopify/shopify-app-js#3583)
  4. Offline sessions and Prisma Session refresh columns
  5. Gadget.dev shutdown exposure (31 Mar 2027)
  6. Insecure http:// fetch calls in extensions/**

Options:
  --md        Print a copy-paste Markdown client audit report
  --json      Print machine-readable JSON
  -h, --help  Show this help
  --version   Show version

Exit codes: 0 clean (no FAIL findings), 1 FAIL findings, 2 usage or target error.`;

// ---------------------------------------------------------------------------
// TOML subset parser with line map
// ---------------------------------------------------------------------------

function lineNumberAt(src, pos) {
  let line = 1;
  const end = Math.min(pos, src.length);
  for (let i = 0; i < end; i++) {
    if (src.charCodeAt(i) === 10) line++;
  }
  return line;
}

function parseToml(src) {
  const s = String(src).replace(/^\uFEFF/, '').replace(/\r\n?/g, '\n');
  let i = 0;
  const root = Object.create(null);
  const lines = new Map();
  const declared = new WeakSet();
  let cur = root;
  let curPathStr = '';

  function fail(message, pos) {
    const at = typeof pos === 'number' ? pos : i;
    const line = lineNumberAt(s, at);
    const err = new Error(`Line ${line}: ${message}`);
    err.line = line;
    throw err;
  }

  function skip(includeNewlines) {
    for (;;) {
      const c = s[i];
      if (c === ' ' || c === '\t' || (includeNewlines && (c === '\n' || c === '\r'))) {
        i++;
        continue;
      }
      if (c === '#') {
        while (i < s.length && s[i] !== '\n') i++;
        continue;
      }
      return;
    }
  }

  function parseString() {
    const quote = s[i];
    const triple = s.slice(i, i + 3) === quote.repeat(3);
    const close = triple ? quote.repeat(3) : quote;
    i += close.length;
    if (triple) {
      if (s[i] === '\n') i++;
    }
    let out = '';
    while (i < s.length) {
      if (s.slice(i, i + close.length) === close) {
        i += close.length;
        return out;
      }
      if (!triple && s[i] === '\n') fail('unterminated string', i);
      if (quote === '"' && s[i] === '\\') {
        const esc = s[++i];
        const simple = { b: '\b', t: '\t', n: '\n', f: '\f', r: '\r', '"': '"', '\\': '\\' };
        if (esc === 'u' || esc === 'U') {
          const len = esc === 'u' ? 4 : 8;
          const hex = s.slice(i + 1, i + 1 + len);
          if (hex.length !== len || !/^[0-9a-fA-F]+$/.test(hex)) fail('invalid unicode escape');
          out += String.fromCodePoint(parseInt(hex, 16));
          i += len + 1;
        } else if (Object.prototype.hasOwnProperty.call(simple, esc)) {
          out += simple[esc];
          i++;
        } else if (triple && /\s/.test(esc || '')) {
          while (i < s.length && /\s/.test(s[i])) i++;
        } else {
          fail('invalid escape sequence', i);
        }
      } else {
        out += s[i++];
      }
    }
    fail('unterminated string');
  }

  function parseKey() {
    const parts = [];
    for (;;) {
      skip(false);
      if (s[i] === '"' || s[i] === "'") {
        parts.push(parseString());
      } else {
        const m = /^[A-Za-z0-9_-]+/.exec(s.slice(i));
        if (!m) fail('expected a key');
        parts.push(m[0]);
        i += m[0].length;
      }
      skip(false);
      if (s[i] !== '.') return parts;
      i++;
    }
  }

  function getTable(parent, key) {
    if (parent[key] === undefined) parent[key] = Object.create(null);
    let t = parent[key];
    if (Array.isArray(t)) t = t[t.length - 1];
    if (!t || typeof t !== 'object' || Array.isArray(t)) fail(`"${key}" is not a table`);
    return t;
  }

  function setKey(table, parts, value) {
    let t = table;
    for (const part of parts.slice(0, -1)) t = getTable(t, part);
    const last = parts[parts.length - 1];
    if (Object.prototype.hasOwnProperty.call(t, last)) fail(`duplicate key "${last}"`);
    t[last] = value;
  }

  function parseValue() {
    const c = s[i];
    if (c === '"' || c === "'") return parseString();
    if (c === '[') {
      const arr = [];
      i++;
      for (;;) {
        skip(true);
        if (i >= s.length) fail('unterminated array');
        if (s[i] === ']') {
          i++;
          return arr;
        }
        arr.push(parseValue());
        skip(true);
        if (s[i] === ',') {
          i++;
          continue;
        }
        if (s[i] === ']') {
          i++;
          return arr;
        }
        fail('expected "," or "]" in array');
      }
    }
    if (c === '{') {
      const obj = Object.create(null);
      i++;
      for (;;) {
        skip(true);
        if (s[i] === '}') {
          i++;
          return obj;
        }
        const k = parseKey();
        skip(false);
        if (s[i] !== '=') fail('expected "=" in inline table');
        i++;
        skip(false);
        setKey(obj, k, parseValue());
        skip(true);
        if (s[i] === '}') {
          i++;
          return obj;
        }
        if (s[i] !== ',') fail('expected "," or "}" in inline table');
        i++;
      }
    }
    const m = /^[^\s,\]}#]+/.exec(s.slice(i));
    if (!m) fail('missing value');
    const tok = m[0];
    if (tok === 'true') {
      i += 4;
      return true;
    }
    if (tok === 'false') {
      i += 5;
      return false;
    }
    if (/^[+-]?\d[\d_]*(?:\.\d+)?(?:[eE][+-]?\d+)?$/.test(tok)) {
      i += tok.length;
      return Number(tok.replace(/_/g, ''));
    }
    if (/^\d{4}-\d{2}-\d{2}(?:[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})?)?$/.test(tok)) {
      i += tok.length;
      return tok;
    }
    fail(`unquoted or unsupported value ${tok}`);
  }

  for (;;) {
    skip(true);
    if (i >= s.length) return { value: root, lines };
    const stmtStart = i;
    if (s[i] === '[') {
      const many = s[i + 1] === '[';
      const close = many ? ']]' : ']';
      i += close.length;
      const pathParts = parseKey();
      skip(false);
      if (s.slice(i, i + close.length) !== close) fail('unclosed table header');
      i += close.length;
      const headerLine = lineNumberAt(s, stmtStart);
      let parent = root;
      for (const part of pathParts.slice(0, -1)) parent = getTable(parent, part);
      const last = pathParts[pathParts.length - 1];
      const fullHeader = pathParts.join('.');
      if (many) {
        if (parent[last] === undefined) parent[last] = [];
        if (!Array.isArray(parent[last])) fail(`"${last}" is not an array of tables`);
        const obj = Object.create(null);
        parent[last].push(obj);
        const idx = parent[last].length - 1;
        cur = obj;
        curPathStr = `${fullHeader}[${idx}]`;
        lines.set(curPathStr, headerLine);
      } else {
        if (parent[last] === undefined) parent[last] = Object.create(null);
        cur = parent[last];
        if (!cur || typeof cur !== 'object' || Array.isArray(cur)) fail(`"${last}" is not a table`);
        if (declared.has(cur)) fail(`section [${fullHeader}] is declared twice`);
        declared.add(cur);
        curPathStr = fullHeader;
        lines.set(curPathStr, headerLine);
      }
      skip(false);
      if (i < s.length && s[i] !== '\n') fail('unexpected text after table header');
    } else {
      const keyStart = i;
      const keyParts = parseKey();
      const keyLine = lineNumberAt(s, keyStart);
      skip(false);
      if (s[i] !== '=') fail(`expected "=" after ${keyParts.join('.')}`);
      i++;
      skip(false);
      const value = parseValue();
      setKey(cur, keyParts, value);
      const fullKey = curPathStr ? `${curPathStr}.${keyParts.join('.')}` : keyParts.join('.');
      lines.set(fullKey, keyLine);
      skip(false);
      if (i < s.length && s[i] !== '\n') fail('unexpected text after value');
    }
  }
}

function isTable(v) {
  return !!v && typeof v === 'object' && !Array.isArray(v);
}

function table(v) {
  return isTable(v) ? v : Object.create(null);
}

function list(v) {
  return Array.isArray(v) ? v : [];
}

function lineOf(lines, key, fallback) {
  const v = lines.get(key);
  return v === undefined ? (fallback || 1) : v;
}

// ---------------------------------------------------------------------------
// TOML origin validation (Shopify app configuration reference)
// ---------------------------------------------------------------------------

const SHOPIFY_HOST_RE = /(^|\.)(myshopify\.com|shopify\.com|shopifycdn\.com|shopifycdn\.net)$/;
const SHARED_HOST_RE = /^(s3([.-][a-z0-9-]+)?\.amazonaws\.com|storage\.googleapis\.com|firebasestorage\.googleapis\.com)$/;
const IPV4_RE = /^\d{1,3}(\.\d{1,3}){3}$/;
const HOSTNAME_RE = /^[a-z0-9_-]+(\.[a-z0-9_-]+)+$/;

function originProblem(o) {
  if (typeof o !== 'string') return 'not a string';
  if (o === '*') return 'bare "*" is not allowed; list each HTTPS/WSS origin or use a leading wildcard such as https://*.example.com';
  const m = /^([a-z][a-z0-9+.-]*):\/\/([^\/?#]*)(.*)$/i.exec(o);
  if (o.indexOf('*') > -1 && !(m && /^\*\.[^*]+$/.test(m[2]) && m[3].indexOf('*') < 0)) {
    return 'wildcard is only allowed as a leading *. subdomain';
  }
  if (!m) return 'needs an https:// or wss:// scheme';
  if (/^(http|ws)$/i.test(m[1])) return 'insecure scheme, use https:// or wss://';
  if (m[1] + m[2] !== (m[1] + m[2]).toLowerCase()) return 'must be lowercase';
  if (m[1] !== 'https' && m[1] !== 'wss') return 'only https:// and wss:// are allowed';
  const wild = m[2].indexOf('*.') === 0;
  const host = m[2].replace(/^\*\./, '').replace(/:\d+$/, '');
  const shared = SHARED_HOST_RE.test(host);
  const bucket = shared && m[1] === 'https' && (host.indexOf('firebase') === 0 ? /^\/v0\/b\/[^\/?#]+\/$/.test(m[3]) : /^\/[^\/?#]+\/$/.test(m[3]));
  if (m[3] && !bucket) return 'no path, query or trailing slash allowed';
  if (/:443$/.test(m[2])) return 'drop the default port 443';
  if (host.charAt(0) === '[' || IPV4_RE.test(host)) return 'IP addresses are not allowed';
  if (host === 'localhost') return 'localhost is not allowed';
  if (SHOPIFY_HOST_RE.test(host)) return 'Shopify domains must be left out';
  if ((shared && !bucket) || (wild && host === 'amazonaws.com')) return 'shared storage host, list your own bucket host or bucket path';
  if (!HOSTNAME_RE.test(host)) return 'not a valid host name';
  return null;
}

// ---------------------------------------------------------------------------
// TOML checks
// ---------------------------------------------------------------------------

function analyzeTomlFile(relPath, absPath, ctx, add) {
  let src;
  try {
    src = fs.readFileSync(absPath, 'utf8');
  } catch (err) {
    add('FAIL', 'toml-config', 'TOML_READ_ERROR', 'Could not read Shopify TOML config', err.message, { file: relPath, line: 1 });
    return;
  }

  let doc;
  try {
    doc = parseToml(src);
  } catch (err) {
    add(
      'FAIL',
      'toml-config',
      'TOML_PARSE_ERROR',
      'Invalid TOML syntax',
      `${err.message}. Fix the syntax and run again; remaining TOML checks were skipped for this file.`,
      { file: relPath, line: err.line || 1 }
    );
    return;
  }

  const d = doc.value;
  const lines = doc.lines;
  const access = table(d.access_scopes);
  const hooks = table(d.webhooks);

  if (!['client_id', 'application_url', 'access_scopes', 'auth', 'webhooks', 'network_access', 'embedded', 'name'].some((k) => d[k] !== undefined)) {
    add(
      'WARN',
      'toml-config',
      'TOML_NOT_SHOPIFY_APP_CONFIG',
      'This TOML file does not look like a Shopify app config',
      'None of client_id, application_url, [access_scopes], [auth], [webhooks] or [network_access] was found. Checks continued, but verify the file name and target directory.',
      { file: relPath, line: 1 }
    );
  }

  // Legacy install flow
  const legacyKey = access.use_legacy_install_flow !== undefined ? 'access_scopes.use_legacy_install_flow' : 'use_legacy_install_flow';
  const legacyValue = access.use_legacy_install_flow !== undefined ? access.use_legacy_install_flow : d.use_legacy_install_flow;
  const legacyLine = lineOf(lines, legacyKey, lineOf(lines, 'access_scopes', 1));
  if (legacyValue === true) {
    add(
      'WARN',
      'toml-config',
      'TOML_LEGACY_INSTALL_FLOW',
      'Legacy install flow is enabled (use_legacy_install_flow = true)',
      'Still supported with no Jan 1 deadline of its own, but Shopify ignores [access_scopes] scopes while it is on and managed installation is the path for token exchange. Move to managed installation, then set use_legacy_install_flow = false and test a fresh install.',
      { file: relPath, line: legacyLine, fix: 'use_legacy_install_flow = false' }
    );
  } else if (legacyValue !== undefined && legacyValue !== false) {
    add(
      'WARN',
      'toml-config',
      'TOML_LEGACY_INSTALL_FLOW_TYPE',
      'use_legacy_install_flow should be a boolean',
      'Set it to true while migrating or false once token exchange is handled.',
      { file: relPath, line: legacyLine }
    );
  } else {
    add(
      'PASS',
      'toml-config',
      'TOML_LEGACY_INSTALL_FLOW',
      'Shopify managed installation (use_legacy_install_flow not enabled)',
      'use_legacy_install_flow is off.',
      { file: relPath, line: legacyLine }
    );
  }

  // Webhook API version
  const version = hooks.api_version;
  const versionLine = lineOf(lines, 'webhooks.api_version', lineOf(lines, 'webhooks', 1));
  const isStableVersion = typeof version === 'string' && /^\d{4}-(01|04|07|10)$/.test(version);
  if (version === undefined) {
    add(
      'FAIL',
      'toml-config',
      'TOML_WEBHOOK_API_VERSION_MISSING',
      'Missing [webhooks] api_version',
      `Set api_version = "${LATEST_API_VERSION}" under [webhooks].`,
      { file: relPath, line: lineOf(lines, 'webhooks', 1), fix: `[webhooks]\napi_version = "${LATEST_API_VERSION}"` }
    );
  } else if (version === 'unstable') {
    add(
      'WARN',
      'toml-config',
      'TOML_WEBHOOK_API_VERSION_UNSTABLE',
      'Webhook api_version = "unstable" is not pinned',
      `Unstable tracks Shopify changes without warning. Pin a supported quarterly version such as "${LATEST_API_VERSION}".`,
      { file: relPath, line: versionLine }
    );
  } else if (!isStableVersion) {
    add(
      'FAIL',
      'toml-config',
      'TOML_WEBHOOK_API_VERSION_INVALID',
      `Invalid webhooks.api_version ${JSON.stringify(version)}`,
      `Use a stable quarterly version such as "${LATEST_API_VERSION}" (format YYYY-MM with month 01, 04, 07 or 10).`,
      { file: relPath, line: versionLine }
    );
  } else if (version < '2026-01') {
    add(
      'FAIL',
      'toml-config',
      'TOML_WEBHOOK_API_VERSION_UNSUPPORTED',
      `Webhook api_version ${version} is no longer supported`,
      `Versions 2025-10 and older are unsupported. Move to "${LATEST_API_VERSION}" and retest your webhook payload handlers.`,
      { file: relPath, line: versionLine, deadline: '2026-10-16' }
    );
  } else if (version === '2026-01') {
    add(
      'WARN',
      'toml-config',
      'TOML_WEBHOOK_API_VERSION_EXPIRING',
      'Webhook api_version 2026-01 goes out of support on 16 Jan 2027',
      `Move to "${LATEST_API_VERSION}" before 16 Jan 2027 and retest your webhook payload handlers.`,
      { file: relPath, line: versionLine, deadline: '2027-01-16' }
    );
  } else if (version > LATEST_API_VERSION) {
    add(
      'WARN',
      'toml-config',
      'TOML_WEBHOOK_API_VERSION_FUTURE',
      `Webhook api_version ${version} is newer than the latest verified stable (${LATEST_API_VERSION})`,
      'Confirm Shopify has released this version and supports it before relying on it.',
      { file: relPath, line: versionLine }
    );
  } else {
    add(
      'PASS',
      'toml-config',
      'TOML_WEBHOOK_API_VERSION_OK',
      `Webhook api_version ${version} is supported`,
      'Supported on 1 Jan 2027.',
      { file: relPath, line: versionLine }
    );
  }

  // GDPR privacy webhooks
  const subs = list(hooks.subscriptions).filter(isTable);
  const have = [];
  const badUris = [];
  let complianceUri = null;
  let topicsOnlyCompliance = false;

  subs.forEach((sub, idx) => {
    const subLine = lineOf(lines, `webhooks.subscriptions[${idx}]`, lineOf(lines, 'webhooks', 1));
    const uriLine = lineOf(lines, `webhooks.subscriptions[${idx}].uri`, subLine);
    const topicsRaw = sub.compliance_topics;
    const regularTopics = list(sub.topics).filter((t) => typeof t === 'string');
    if (regularTopics.some((t) => GDPR_TOPICS.includes(t))) topicsOnlyCompliance = true;

    const hasComplianceTopics = topicsRaw !== undefined;
    if (hasComplianceTopics && !Array.isArray(topicsRaw)) {
      badUris.push({ line: lineOf(lines, `webhooks.subscriptions[${idx}].compliance_topics`, subLine), value: '(not an array)', detail: 'compliance_topics must be an array of topic strings' });
      return;
    }
    const topics = list(topicsRaw).filter((t) => typeof t === 'string');
    const uriOk = typeof sub.uri === 'string' && WEBHOOK_URI_RE.test(sub.uri);
    if (topics.length > 0) {
      if (!uriOk) {
        badUris.push({
          line: uriLine,
          value: sub.uri === undefined ? '(missing uri)' : JSON.stringify(sub.uri),
          detail: 'Compliance webhook subscription needs an https:// URL, a relative path such as "/webhooks", a pubsub:// URI or an EventBridge ARN',
        });
        return;
      }
      for (const t of topics) have.push(t);
      if (!complianceUri) complianceUri = sub.uri;
    } else if (sub.uri !== undefined && !uriOk) {
      badUris.push({
        line: uriLine,
        value: JSON.stringify(sub.uri),
        detail: 'Webhook subscription URI must be https://, a relative path such as "/webhooks", a pubsub:// URI or an EventBridge ARN',
      });
    }
  });

  for (const bad of badUris) {
    add(
      'FAIL',
      'toml-config',
      'TOML_WEBHOOK_SUBSCRIPTION_URI',
      'Webhook subscription URI is missing or not secure',
      `${bad.value}: ${bad.detail}.`,
      { file: relPath, line: bad.line }
    );
  }

  const missingTopics = GDPR_TOPICS.filter((t) => !have.includes(t));
  const legacyPrivacy = table(hooks.privacy_compliance);
  const legacyKeys = ['customer_data_request_url', 'customer_deletion_url', 'shop_deletion_url'];
  const legacyOk = legacyKeys.every((k) => typeof legacyPrivacy[k] === 'string' && /^https:\/\//i.test(legacyPrivacy[k]));
  const missingLine = subs.length
    ? lineOf(lines, `webhooks.subscriptions[${subs.length - 1}]`, lineOf(lines, 'webhooks', 1))
    : lineOf(lines, 'webhooks', 1);

  if (missingTopics.length === 0) {
    add(
      'PASS',
      'toml-config',
      'TOML_GDPR_WEBHOOKS_OK',
      'All 3 mandatory compliance webhook topics are subscribed',
      GDPR_TOPICS.join(', '),
      { file: relPath, line: lineOf(lines, 'webhooks', 1) }
    );
  } else if (legacyOk) {
    add(
      'WARN',
      'toml-config',
      'TOML_GDPR_WEBHOOKS_LEGACY',
      'Compliance webhooks use the old [webhooks.privacy_compliance] format',
      'All 3 URLs are set. Move them to compliance_topics under [[webhooks.subscriptions]] and confirm the topics in your released version.',
      {
        file: relPath,
        line: lineOf(lines, 'webhooks.privacy_compliance', lineOf(lines, 'webhooks', 1)),
        fix: `[[webhooks.subscriptions]]\ncompliance_topics = [${GDPR_TOPICS.map((t) => JSON.stringify(t)).join(', ')}]\nuri = ${JSON.stringify(complianceUri || '/webhooks')}`,
      }
    );
  } else {
    add(
      'FAIL',
      'toml-config',
      'TOML_GDPR_WEBHOOKS_MISSING',
      'Missing mandatory GDPR compliance webhook topics',
      `Missing: ${missingTopics.join(', ')}. Subscribe with compliance_topics under [[webhooks.subscriptions]] using an https:// or relative /... uri, verify the HMAC, and answer privacy requests within 30 days.${topicsOnlyCompliance ? ' Compliance topic names were found under topics; move them to compliance_topics.' : ''}`,
      {
        file: relPath,
        line: missingLine,
        fix: `[[webhooks.subscriptions]]\ncompliance_topics = [${missingTopics.map((t) => JSON.stringify(t)).join(', ')}]\nuri = ${JSON.stringify(complianceUri || '/webhooks')}`,
      }
    );
  }

  // Gadget-hosted app URLs (application_url, redirect_urls, webhook uri) die with Gadget on 31 Mar 2027.
  src.replace(/\r\n?/g, '\n').split('\n').forEach((text, idx) => {
    if (/^\s*#/.test(text)) return;
    const m = GADGET_HOST_RE.exec(text.replace(/\s#.*$/, ''));
    if (!m) return;
    ctx.track.gadgetFindings++;
    add(
      'FAIL',
      'gadget-exposure',
      'TOML_GADGET_APP_URL',
      `Gadget hosted URL in app config: ${m[1]}`,
      `${relPath} points Shopify at ${m[1]}. Gadget.dev shuts down on 31 Mar 2027; app URLs, OAuth redirects and webhooks on gadget.app stop working. Move the backend and update this config, then deploy and release before the shutdown.`,
      { file: relPath, line: idx + 1, deadline: '2027-03-31' }
    );
  });

  analyzeTomlNetwork(relPath, d, lines, ctx, add);
}

function analyzeTomlNetwork(relPath, d, lines, ctx, add) {
  if (d.network_access !== undefined && !isTable(d.network_access)) {
    add(
      'FAIL',
      'toml-network-access',
      'TOML_NETWORK_ACCESS_NOT_TABLE',
      '[network_access] must be a table',
      'Declare [network_access] with allowed_sources = ["https://api.example.com"] or allowed_sources = [].',
      { file: relPath, line: lineOf(lines, 'network_access', 1), deadline: '2027-01-01' }
    );
    return;
  }
  const net = table(d.network_access);
  const access = table(d.access_scopes);
  const sources = net.allowed_sources;
  const scopeText = typeof access.scopes === 'string' ? access.scopes : '';
  const scopes = scopeText.split(',').map((s) => s.trim()).filter(Boolean).concat(list(access.optional_scopes).filter((s) => typeof s === 'string'));

  const signals = [];
  if (ctx.hasExtensionsDir) signals.push('extensions/ directory');
  const storefrontScopes = ['write_themes', 'write_script_tags', 'write_open_pixels'].filter((s) => scopes.includes(s));
  if (storefrontScopes.length) signals.push(`${storefrontScopes.join(', ')} scope`);
  if (d.app_proxy !== undefined) signals.push('[app_proxy]');
  const hasStorefrontSurface = signals.length > 0;

  if (sources === undefined) {
    const line = lineOf(lines, 'network_access', 1);
    if (hasStorefrontSurface) {
      add(
        'FAIL',
        'toml-network-access',
        'TOML_NETWORK_ACCESS_MISSING',
        'Missing [network_access] allowed_sources',
        `Detected storefront surface: ${signals.join(', ')}. Shopify rejects deploys without this declaration (since 8 Dec 2026); public apps are delisted on 1 Jan 2027 and out-of-org custom installs can be blocked. Add [network_access] with allowed_sources listing every external origin your storefront code calls, or allowed_sources = [] if it calls no external server, then deploy and release.`,
        {
          file: relPath,
          line,
          deadline: '2027-01-01',
          fix: '[network_access]\nallowed_sources = ["https://api.example.com"]  # or [] if none',
        }
      );
    } else {
      add(
        'WARN',
        'toml-network-access',
        'TOML_NETWORK_ACCESS_MISSING',
        'Missing [network_access] allowed_sources',
        'Not escalated to FAIL: no extensions/ directory, storefront scope (write_themes, write_script_tags, write_open_pixels), or [app_proxy] was found. Required if the app runs on the online store via a theme app extension or app embed, script tags, app proxy, or web pixel. Add the declaration as a precaution.',
        {
          file: relPath,
          line,
          deadline: '2027-01-01',
          fix: '[network_access]\nallowed_sources = []  # or list https:// / wss:// origins',
        }
      );
    }
    return;
  }

  const line = lineOf(lines, 'network_access.allowed_sources', lineOf(lines, 'network_access', 1));
  if (!Array.isArray(sources)) {
    add(
      'FAIL',
      'toml-network-access',
      'TOML_ALLOWED_SOURCES_NOT_ARRAY',
      'allowed_sources must be an array',
      'Use a TOML array of origin strings, for example allowed_sources = ["https://api.example.com"] or allowed_sources = [].',
      { file: relPath, line, deadline: '2027-01-01' }
    );
    return;
  }

  let issueCount = 0;
  if (sources.length > MAX_ORIGINS) {
    issueCount++;
    add(
      'FAIL',
      'toml-network-access',
      'TOML_ALLOWED_SOURCES_LIMIT',
      `${sources.length} origins declared, the hard limit is ${MAX_ORIGINS}`,
      `Remove ${sources.length - MAX_ORIGINS} origin(s). Proxy third parties through one host you own or cover your own subdomains with a leading *. wildcard.`,
      { file: relPath, line, deadline: '2027-01-01' }
    );
  }

  const seen = new Set();
  const reportedDup = new Set();
  for (const origin of sources) {
    const why = originProblem(origin);
    if (why) {
      issueCount++;
      add(
        'FAIL',
        'toml-network-access',
        'TOML_ALLOWED_SOURCES_INVALID',
        `Invalid allowed_sources entry ${JSON.stringify(origin)}`,
        `${why}. Only https:// and wss:// origins are valid; bare * and http:// are rejected.`,
        { file: relPath, line, deadline: '2027-01-01' }
      );
      continue;
    }
    if (seen.has(origin)) {
      issueCount++;
      if (!reportedDup.has(origin)) {
        reportedDup.add(origin);
        add(
          'WARN',
          'toml-network-access',
          'TOML_ALLOWED_SOURCES_DUPLICATE',
          `Duplicate allowed_sources origin ${JSON.stringify(origin)}`,
          'List each origin once.',
          { file: relPath, line }
        );
      }
      continue;
    }
    seen.add(origin);
  }

  if (issueCount === 0) {
    add(
      'PASS',
      'toml-network-access',
      'TOML_ALLOWED_SOURCES_OK',
      `${sources.length} of ${MAX_ORIGINS} origins declared, format valid`,
      sources.length
        ? 'Format is valid. Confirm the list covers every storefront request, including indirect ones.'
        : 'Empty list is a valid declaration only if storefront code calls no external server.',
      { file: relPath, line }
    );
  }
}

// ---------------------------------------------------------------------------
// Source comment / string masking
// ---------------------------------------------------------------------------

function scanSource(src) {
  const n = src.length;
  const noComments = src.split('');
  const skeleton = src.split('');
  let state = 'code';
  let quote = '';

  for (let i = 0; i < n; i++) {
    const ch = src[i];
    const next = src[i + 1];

    if (state === 'code') {
      if (ch === '/' && next === '/') {
        state = 'lineComment';
        noComments[i] = ' ';
        noComments[i + 1] = ' ';
        skeleton[i] = ' ';
        skeleton[i + 1] = ' ';
        i++;
        continue;
      }
      if (ch === '/' && next === '*') {
        state = 'blockComment';
        noComments[i] = ' ';
        noComments[i + 1] = ' ';
        skeleton[i] = ' ';
        skeleton[i + 1] = ' ';
        i++;
        continue;
      }
      if (ch === "'" || ch === '"' || ch === '`') {
        state = ch === "'" ? 'single' : ch === '"' ? 'double' : 'template';
        quote = ch;
        skeleton[i] = ' ';
        continue;
      }
      continue;
    }

    if (state === 'lineComment') {
      if (ch === '\n') {
        state = 'code';
        continue;
      }
      noComments[i] = ' ';
      skeleton[i] = ' ';
      continue;
    }

    if (state === 'blockComment') {
      if (ch === '*' && next === '/') {
        noComments[i] = ' ';
        noComments[i + 1] = ' ';
        skeleton[i] = ' ';
        skeleton[i + 1] = ' ';
        i++;
        state = 'code';
        continue;
      }
      if (ch !== '\n') {
        noComments[i] = ' ';
        skeleton[i] = ' ';
      }
      continue;
    }

    // Inside a string or template literal
    if (ch === '\\') {
      skeleton[i] = ' ';
      if (i + 1 < n) {
        if (src[i + 1] !== '\n') skeleton[i + 1] = ' ';
        i++;
      }
      continue;
    }
    if (ch === quote) {
      skeleton[i] = ' ';
      state = 'code';
      continue;
    }
    if (quote !== '`' && ch === '\n') {
      state = 'code';
      continue;
    }
    if (ch !== '\n') skeleton[i] = ' ';
  }

  return { noComments: noComments.join(''), skeleton: skeleton.join('') };
}

function buildLineStarts(src) {
  const starts = [0];
  for (let i = 0; i < src.length; i++) {
    if (src.charCodeAt(i) === 10) starts.push(i + 1);
  }
  return starts;
}

function lineAtOffset(starts, offset) {
  let lo = 0;
  let hi = starts.length - 1;
  while (lo <= hi) {
    const mid = (lo + hi) >> 1;
    if (starts[mid] <= offset) lo = mid + 1;
    else hi = mid - 1;
  }
  return hi + 1;
}

function findMatchingParen(skeleton, openIdx) {
  let depth = 0;
  for (let i = openIdx; i < skeleton.length; i++) {
    const ch = skeleton[i];
    if (ch === '(') depth++;
    else if (ch === ')') {
      depth--;
      if (depth === 0) return i;
    }
  }
  return skeleton.length - 1;
}

function escapeRegExp(s) {
  return String(s).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

const COORDINATION_RE = /(?:advisory[_\s-]?lock|pg_(?:try_)?advisory(?:_xact)?_lock|sp_getapplock|get_lock\s*\(|single[_\s-]?flight|singleflight|mutex|semaphore|\bwith\w*lock\b|acquire_?lock|acquirelock|release_?lock|redlock|distributed[_\s-]?lock|refresh[_\s-]?lock|session[_\s-]?lock|token[_\s-]?lock|lock_?key|lockkey|lock[_\s-]?refresh|serialize(?:d)?_?refresh|refresh[_\s-]?mutex|refresh[_\s-]?queue|refresh[_\s-]?quarantine|quarantine)/i;

const STORAGE_WRITE_RES = [
  /\bstoreSession\s*\(/g,
  /\b(?:prisma|db|database)\.session\s*\.\s*(?:create|upsert|update|createMany|updateMany)\s*\(/g,
  /\bsession\s*\.\s*(?:create|upsert|update)\s*\(/g,
  /\b(?:Session|OfflineSession)\s*\.\s*(?:create|upsert|update)\s*\(/g,
  /\bsaveSession\s*\(/g,
  /\bputSession\s*\(/g,
];

const REFRESH_TOKEN_RE = /\b(?:refreshToken|refreshTokenExpires|refresh_token|refresh_token_expires)\b/;

// ---------------------------------------------------------------------------
// Code file checks
// ---------------------------------------------------------------------------

function analyzeCodeFile(file, add, track) {
  let raw;
  try {
    raw = fs.readFileSync(file.abs, 'utf8').replace(/^\uFEFF/, '').replace(/\r\n?/g, '\n');
  } catch (err) {
    add('WARN', 'storefront-http', 'CODE_READ_ERROR', 'Could not read source file', `${file.rel}: ${err.message}`, { file: file.rel, line: 1 });
    return;
  }

  const { noComments, skeleton } = scanSource(raw);
  const linesNoComments = noComments.split('\n');
  const linesSkeleton = skeleton.split('\n');
  const lineStarts = buildLineStarts(noComments);
  const lineAt = (offset) => lineAtOffset(lineStarts, offset);

  // ---- a) unauthenticated.admin refresh race (#3583) ----
  const raceRe = /\bunauthenticated\s*\.\s*admin\s*\(/g;
  let rm;
  while ((rm = raceRe.exec(skeleton)) !== null) {
    const line = lineAt(rm.index);
    track.unauthenticatedCalls++;
    const windowText = linesSkeleton.slice(Math.max(0, line - 1 - 40), Math.min(linesSkeleton.length, line + 15)).join('\n');
    if (!COORDINATION_RE.test(windowText)) {
      track.unauthenticatedUncoordinated++;
      add(
        'FAIL',
        'refresh-race',
        'CODE_UNAUTHENTICATED_ADMIN_RACE',
        'unauthenticated.admin() call without nearby refresh coordination',
        'Concurrent unauthenticated.admin() calls can both refresh with the same rotating refresh token and invalidate the session (Shopify/shopify-app-js#3583 refresh race). Wrap the call or the session refresh path in an advisory lock, single-flight, or mutex keyed by shop, then retry once after the lock. If coordination lives in custom session storage outside this window, verify it and treat this as a review prompt.',
        {
          file: file.rel,
          line,
          deadline: '2027-01-01',
          ref: 'https://github.com/Shopify/shopify-app-js/issues/3583',
        }
      );
    }
  }

  // ---- b) offline session storage writes and Prisma fields ----
  const storageCalls = [];
  const offlineSpans = [];
  const seenOpen = new Set();
  for (const re of STORAGE_WRITE_RES) {
    re.lastIndex = 0;
    let sm;
    while ((sm = re.exec(skeleton)) !== null) {
      const openIdx = sm.index + sm[0].length - 1;
      if (skeleton[openIdx] !== '(' || seenOpen.has(openIdx)) continue;
      seenOpen.add(openIdx);
      const endIdx = findMatchingParen(skeleton, openIdx);
      const callLine = lineAt(sm.index);
      const spanNoComments = noComments.slice(sm.index, endIdx + 1);
      const contentNoComments = noComments.slice(openIdx, endIdx + 1);
      const offlineSignal = /\bisOnline\s*:\s*false\b/.test(contentNoComments) || /\boffline\w*\b/i.test(spanNoComments);
      const record = { start: sm.index, end: endIdx, line: callLine, offline: offlineSignal };
      storageCalls.push(record);
      if (!offlineSignal) {
        continue;
      }
      let hasRefresh = REFRESH_TOKEN_RE.test(spanNoComments);
      if (!hasRefresh) {
        const nearby = linesNoComments.slice(Math.max(0, callLine - 1 - 12), Math.min(linesNoComments.length, callLine + 12)).join('\n');
        hasRefresh = REFRESH_TOKEN_RE.test(nearby);
      }
      if (hasRefresh) {
        record.flagged = true;
        offlineSpans.push(record);
        add(
          'PASS',
          'offline-sessions',
          'CODE_OFFLINE_SESSION_WRITE_HAS_REFRESH',
          'Offline session storage write references refreshToken',
          `Offline session write at ${file.rel}:${callLine} references refreshToken/refreshTokenExpires nearby. Confirm both values are persisted and the refresh path is serialized.`,
          { file: file.rel, line: callLine }
        );
      } else {
        record.flagged = true;
        offlineSpans.push(record);
        track.offlineWriteFailures++;
        add(
          'FAIL',
          'offline-sessions',
          'CODE_OFFLINE_SESSION_WRITE_MISSING_REFRESH',
          'Offline session storage write does not persist refreshToken',
          'This write stores an offline session (isOnline: false or offline identifier) without refreshToken/refreshTokenExpires in the call or nearby lines. With expiring offline tokens Shopify rotates access tokens using the refresh token; sessions saved without refresh fields break webhooks and background jobs after expiry (public app delisting 1 Jan 2027, merchant warnings 15 Jan 2027, 403s 1 Apr 2027). Store refreshToken and refreshTokenExpires on the session row and add the matching Prisma Session columns if prisma/schema.prisma exists.',
          { file: file.rel, line: callLine, deadline: '2027-01-01' }
        );
      }
    }
  }

  const onlineFalseRe = /\bisOnline\s*:\s*false\b/g;
  let om;
  while ((om = onlineFalseRe.exec(noComments)) !== null) {
    const offset = om.index;
    if (offlineSpans.some((s) => offset >= s.start && offset <= s.end)) continue;
    const line = lineAt(offset);
    const nearbyText = linesNoComments.slice(Math.max(0, line - 1 - 10), Math.min(linesNoComments.length, line + 10)).join('\n');
    if (REFRESH_TOKEN_RE.test(nearbyText)) {
      add(
        'PASS',
        'offline-sessions',
        'CODE_OFFLINE_SESSION_LITERAL_HAS_REFRESH',
        'Offline session literal (isOnline: false) includes refreshToken nearby',
        `isOnline: false at ${file.rel}:${line} references refreshToken/refreshTokenExpires within 10 lines. Confirm the session row persists both values.`,
        { file: file.rel, line }
      );
      continue;
    }
    const nearStorage = storageCalls.some((s) => Math.abs(s.line - line) <= 12);
    if (nearStorage) {
      track.offlineWriteFailures++;
      add(
        'FAIL',
        'offline-sessions',
        'CODE_OFFLINE_SESSION_WRITE_MISSING_REFRESH',
        'Offline session storage write does not persist refreshToken',
        'This offline session literal (isOnline: false) sits next to a session storage write but has no refreshToken/refreshTokenExpires in scope. With expiring offline tokens Shopify rotates access tokens using the refresh token; store both fields on the session row and add the matching Prisma Session columns if prisma/schema.prisma exists.',
        { file: file.rel, line, deadline: '2027-01-01' }
      );
    } else {
      add(
        'WARN',
        'offline-sessions',
        'CODE_OFFLINE_SESSION_LITERAL_NO_REFRESH',
        'Offline session literal (isOnline: false) has no refreshToken nearby',
        `isOnline: false at ${file.rel}:${line} does not reference refreshToken/refreshTokenExpires within 10 lines. With expiring offline tokens verify this session stores both fields; if the official SDK session storage builds it, confirm the Prisma Session model has the columns and the storage writes them.`,
        { file: file.rel, line, deadline: '2027-01-01' }
      );
    }
  }

  // ---- c) Gadget.dev shutdown exposure ----
  const gadgetPkgRe = /['"](@gadget-client\/[^'"]+|gadget-server(?:\/[^'"]*)?|@gadgetinc\/[^'"]+)['"]/g;
  for (let li = 0; li < linesNoComments.length; li++) {
    const text = linesNoComments[li];
    const lineNo = li + 1;

    gadgetPkgRe.lastIndex = 0;
    const seenPkgs = new Set();
    let gm;
    while ((gm = gadgetPkgRe.exec(text)) !== null) {
      const pkg = gm[1];
      if (seenPkgs.has(pkg)) continue;
      seenPkgs.add(pkg);
      const isImport = /\b(?:from|require|import)\b/.test(text);
      track.gadgetFindings++;
      add(
        'FAIL',
        'gadget-exposure',
        'CODE_GADGET_PACKAGE',
        `Gadget package ${isImport ? 'import' : 'reference'}: ${pkg}`,
        `Code depends on Gadget (${pkg}). Gadget.dev shuts down on 31 Mar 2027; apps still importing Gadget SDKs or calling Gadget-hosted backends stop working unless migrated off Gadget before the shutdown. Inventory models, actions and routes, export data through the Gadget API, and move the backend to a stack you operate.`,
        { file: file.rel, line: lineNo, deadline: '2027-03-31' }
      );
    }

    if (/\bgadget\.dev\b/i.test(text)) {
      track.gadgetFindings++;
      add(
        'FAIL',
        'gadget-exposure',
        'CODE_GADGET_DOMAIN',
        'Gadget.dev domain reference',
        'Code references gadget.dev. Gadget.dev shuts down on 31 Mar 2027. Remove runtime dependencies on Gadget hosted services and documentation links used in production flows, and complete the migration before the shutdown.',
        { file: file.rel, line: lineNo, deadline: '2027-03-31' }
      );
    }

    const appHostMatch = GADGET_HOST_RE.exec(text);
    if (appHostMatch) {
      const host = appHostMatch[1];
      track.gadgetFindings++;
      add(
        'FAIL',
        'gadget-exposure',
        'CODE_GADGET_APP_URL',
        `Gadget hosted URL reference: ${host}`,
        `Code references ${host}. Gadget.dev shuts down on 31 Mar 2027; Gadget-hosted API backends (including api.gadget.app) stop serving requests after the shutdown. Move the backend off Gadget and update every client and webhook endpoint before 31 Mar 2027.`,
        { file: file.rel, line: lineNo, deadline: '2027-03-31' }
      );
    }
  }

  // ---- d) hardcoded http:// external fetch calls in extensions/** ----
  if (file.rel.startsWith('extensions/')) {
    analyzeExtensionHttp(file, noComments, skeleton, linesNoComments, lineStarts, add, track);
  }
}

function analyzeExtensionHttp(file, noComments, skeleton, linesNoComments, lineStarts, add, track) {
  track.extensionFilesScanned++;
  const httpRe = /http:\/\//gi;
  const flaggedLines = new Set();
  let hm;
  while ((hm = httpRe.exec(noComments)) !== null) {
    const offset = hm.index;
    const line = lineAtOffset(lineStarts, offset);
    if (flaggedLines.has(line)) continue;

    const lineText = linesNoComments[line - 1] || '';
    const tail = noComments.slice(offset, offset + 500);
    const urlMatch = /^http:\/\/[^\s'"`<>)\]}]+/i.exec(tail);
    const url = urlMatch ? urlMatch[0] : 'http://';
    const hostMatch = /^http:\/\/([^\/:?#\s'"`]+)/i.exec(url);
    const host = hostMatch ? hostMatch[1].toLowerCase() : '';

    const contextLines = linesNoComments.slice(Math.max(0, line - 1 - 4), Math.min(linesNoComments.length, line + 2)).join('\n');
    const networkIndicator = /\b(?:fetch|axios(?:\.[a-z]+)?|XMLHttpRequest|sendBeacon|WebSocket|EventSource|got|ky|superagent)\s*\(|\$\.(?:ajax|get|post|getJSON|getScript)\s*\(|\.open\s*\(\s*['"](?:GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)['"]|\burl\s*:/i.test(contextLines);

    let usedInCall = false;
    const assignMatch = /\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*(?::[^=]+)?=\s*['"`]http:\/\//i.exec(lineText);
    if (assignMatch) {
      const id = assignMatch[1];
      const callRe = new RegExp(`\\b(?:fetch|axios(?:\\.\\w+)?|\\$\\.(?:ajax|get|post|getJSON)|got|ky)\\s*\\([^;]*\\b${escapeRegExp(id)}\\b`);
      usedInCall = callRe.test(skeleton);
    }

    if (NON_NETWORK_NAMESPACE_HOSTS.has(host) && !networkIndicator && !usedInCall) continue;
    if (!networkIndicator && !usedInCall) continue;

    flaggedLines.add(line);
    track.extensionHttpFindings++;
    add(
      'FAIL',
      'storefront-http',
      'EXT_INSECURE_HTTP_FETCH',
      `Hardcoded http:// network call in storefront extension`,
      `Storefront extension code calls ${url} over http://. Mixed content is blocked in the Shopify storefront and [network_access] allowed_sources accepts only https:// and wss:// origins. Switch to https:// and add that origin to shopify.app.toml [network_access] allowed_sources.`,
      {
        file: file.rel,
        line,
        deadline: '2027-01-01',
        fix: url.replace(/^http:\/\//i, 'https://'),
      }
    );
  }
}

// ---------------------------------------------------------------------------
// Prisma and package.json checks
// ---------------------------------------------------------------------------

function analyzePrismaFile(file, add) {
  let raw;
  try {
    raw = fs.readFileSync(file.abs, 'utf8').replace(/^\uFEFF/, '').replace(/\r\n?/g, '\n');
  } catch (err) {
    add('WARN', 'offline-sessions', 'PRISMA_READ_ERROR', 'Could not read Prisma schema', `${file.rel}: ${err.message}`, { file: file.rel, line: 1 });
    return true;
  }
  const lines = raw.split('\n');
  let start = -1;
  for (let i = 0; i < lines.length; i++) {
    if (/^\s*model\s+Session\s*\{/.test(lines[i])) {
      start = i;
      break;
    }
  }
  if (start === -1) return false;

  let depth = 0;
  let end = start;
  for (let i = start; i < lines.length; i++) {
    const clean = lines[i].replace(/\/\/.*$/, '');
    for (const ch of clean) {
      if (ch === '{') depth++;
      else if (ch === '}') depth--;
    }
    end = i;
    if (depth <= 0) break;
  }

  const fields = new Set();
  if (end > start) {
    for (let i = start + 1; i < end; i++) {
      const m = /^\s*(refreshToken|refreshTokenExpires)\s+\S/.exec(lines[i]);
      if (m) fields.add(m[1]);
    }
  } else {
    const line = lines[start];
    const body = line.slice(line.indexOf('{') + 1, line.lastIndexOf('}'));
    for (const name of ['refreshToken', 'refreshTokenExpires']) {
      if (new RegExp(`\\b${name}\\s+\\S`).test(body)) fields.add(name);
    }
  }

  const missing = ['refreshToken', 'refreshTokenExpires'].filter((f) => !fields.has(f));
  if (missing.length) {
    const additions = missing.map((f) => `${f}${f === 'refreshTokenExpires' ? ' DateTime?' : ' String?'}`).join('\n  ');
    add(
      'FAIL',
      'offline-sessions',
      'PRISMA_SESSION_MISSING_REFRESH_COLUMNS',
      `Prisma Session model is missing ${missing.join(' and ')}`,
      `With expiring offline tokens Shopify returns a rotating refresh token and its expiry. Without these columns the session storage cannot persist them, so background jobs and webhooks fail after the access token expires (public app delisting 1 Jan 2027, merchant warnings 15 Jan 2027, 403s 1 Apr 2027). Add the missing fields to model Session, run a Prisma migration, and confirm session storage reads and writes both fields.`,
      {
        file: file.rel,
        line: start + 1,
        deadline: '2027-01-01',
        fix: `model Session {\n  // existing fields...\n  ${additions}\n}`,
      }
    );
  } else {
    add(
      'PASS',
      'offline-sessions',
      'PRISMA_SESSION_REFRESH_COLUMNS_OK',
      'Prisma Session model stores refreshToken and refreshTokenExpires',
      'Both columns are present in model Session.',
      { file: file.rel, line: start + 1 }
    );
  }
  return true;
}

function analyzePackageJson(file, add, track) {
  let raw;
  try {
    raw = fs.readFileSync(file.abs, 'utf8').replace(/^\uFEFF/, '');
  } catch (err) {
    return;
  }
  let pkg;
  try {
    pkg = JSON.parse(raw);
  } catch (err) {
    return;
  }
  if (!pkg || typeof pkg !== 'object' || Array.isArray(pkg)) return;
  const rawLines = raw.split(/\r?\n/);
  const sections = ['dependencies', 'devDependencies', 'peerDependencies', 'optionalDependencies'];
  for (const section of sections) {
    const deps = pkg[section];
    if (!deps || typeof deps !== 'object' || Array.isArray(deps)) continue;
    for (const name of Object.keys(deps)) {
      if (!/^@gadget-client\//.test(name) && name !== 'gadget-server' && !/^gadget-server\//.test(name) && !/^@gadgetinc\//.test(name)) continue;
      const idx = rawLines.findIndex((l) => l.includes(`"${name}"`));
      const line = idx >= 0 ? idx + 1 : 1;
      track.gadgetFindings++;
      add(
        'FAIL',
        'gadget-exposure',
        'CODE_GADGET_PACKAGE',
        `Gadget dependency in ${section}: ${name}`,
        `${name} is declared in ${section} of ${file.rel}. Gadget.dev shuts down on 31 Mar 2027; migrate the backend off Gadget and remove the dependency before the shutdown.`,
        { file: file.rel, line, deadline: '2027-03-31' }
      );
    }
  }
}

// ---------------------------------------------------------------------------
// Repository walk and orchestration
// ---------------------------------------------------------------------------

function walkFiles(root) {
  const files = [];
  function walk(dir, rel) {
    let entries;
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch (err) {
      return;
    }
    entries.sort((a, b) => a.name.localeCompare(b.name));
    for (const entry of entries) {
      if (entry.isSymbolicLink()) continue;
      const childRel = rel ? `${rel}/${entry.name}` : entry.name;
      const abs = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        if (SKIP_DIRS.has(entry.name)) continue;
        walk(abs, childRel);
      } else if (entry.isFile()) {
        files.push({ rel: childRel, abs, name: entry.name, ext: path.extname(entry.name).toLowerCase() });
      }
    }
  }
  walk(root, '');
  return files;
}

function analyzeProject(targetDir) {
  const root = path.resolve(targetDir);
  const files = walkFiles(root);
  // ponytail: .liquid only under extensions/, for inline storefront <script> fetches.
  const codeFiles = files.filter((f) => CODE_EXTS.has(f.ext) || (f.ext === '.liquid' && f.rel.startsWith('extensions/')));
  const tomlFiles = files.filter((f) => TOML_NAME_RE.test(f.name));
  const packageFiles = files.filter((f) => f.name === 'package.json');
  // Covers prisma/schema.prisma and multi-file schemas (prisma/schema/*.prisma).
  const prismaFiles = files.filter((f) => f.ext === '.prisma');

  let hasExtensionsDir = false;
  try {
    const extStat = fs.statSync(path.join(root, 'extensions'));
    hasExtensionsDir = extStat.isDirectory();
  } catch (err) {
    hasExtensionsDir = false;
  }

  const findings = [];
  const add = (severity, check, code, title, detail, opts = {}) => {
    findings.push({
      severity,
      check,
      code,
      title,
      detail: detail || '',
      file: opts.file || null,
      line: Number.isInteger(opts.line) ? opts.line : null,
      deadline: opts.deadline || null,
      fix: opts.fix || null,
      ref: opts.ref || null,
    });
  };

  const track = {
    unauthenticatedCalls: 0,
    unauthenticatedUncoordinated: 0,
    offlineWriteFailures: 0,
    gadgetFindings: 0,
    extensionFilesScanned: 0,
    extensionHttpFindings: 0,
  };
  const ctx = { root, files, codeFiles, tomlFiles, hasExtensionsDir, prismaFiles, track };

  if (tomlFiles.length === 0) {
    add(
      'WARN',
      'toml-config',
      'TOML_CONFIG_NOT_FOUND',
      'No shopify.app*.toml found',
      'Could not verify install flow, webhook api_version, GDPR topics, or [network_access] allowed_sources. Point the tool at the Shopify app directory or confirm the app config location.',
      {}
    );
  }
  for (const f of tomlFiles) analyzeTomlFile(f.rel, f.abs, ctx, add);

  for (const f of codeFiles) analyzeCodeFile(f, add, track);
  for (const f of packageFiles) analyzePackageJson(f, add, track);
  let sessionModels = 0;
  for (const f of prismaFiles) if (analyzePrismaFile(f, add)) sessionModels++;
  if (prismaFiles.length && !sessionModels) {
    add(
      'WARN',
      'offline-sessions',
      'PRISMA_SESSION_MODEL_MISSING',
      'Prisma schema has no Session model',
      `${prismaFiles.map((f) => f.rel).join(', ')} exist${prismaFiles.length === 1 ? 's' : ''} but no \`model Session { ... }\` block was found. If Prisma stores Shopify sessions, add refreshToken and refreshTokenExpires fields to the session model.`,
      { file: prismaFiles[0].rel, line: 1 }
    );
  }

  if (track.unauthenticatedUncoordinated === 0) {
    if (track.unauthenticatedCalls > 0) {
      add(
        'PASS',
        'refresh-race',
        'CODE_REFRESH_COORDINATED',
        `${track.unauthenticatedCalls} unauthenticated.admin() call(s) have nearby refresh coordination`,
        'Advisory-lock, single-flight, or mutex coordination was found within the 40-line-before / 15-line-after window.',
        {}
      );
    } else {
      add(
        'PASS',
        'refresh-race',
        'CODE_NO_UNAUTHENTICATED_ADMIN',
        'No unauthenticated.admin() calls found',
        'Nothing to check for the #3583 refresh race in scanned code files.',
        {}
      );
    }
  }

  if (track.gadgetFindings === 0) {
    add(
      'PASS',
      'gadget-exposure',
      'CODEBASE_NO_GADGET_EXPOSURE',
      'No Gadget.dev references found',
      'No gadget.dev, gadget.app, @gadget-client/, gadget-server, or @gadgetinc/ references found in scanned code or package.json dependencies.',
      {}
    );
  }

  if (track.extensionHttpFindings === 0) {
    if (!hasExtensionsDir) {
      add(
        'PASS',
        'storefront-http',
        'EXT_NO_EXTENSIONS_DIR',
        'No extensions/ directory; no storefront extension code to scan',
        'Storefront HTTP check did not run because extensions/ does not exist at the repo root.',
        {}
      );
    } else {
      add(
        'PASS',
        'storefront-http',
        'EXT_NO_INSECURE_HTTP_FETCH',
        `No hardcoded http:// network calls in ${track.extensionFilesScanned} extension file(s)`,
        'Scanned JS/TS files under extensions/ found no insecure http:// fetch calls.',
        {}
      );
    }
  }

  for (const c of CHECKS) {
    if (!findings.some((f) => f.check === c.id)) {
      add('PASS', c.id, 'CHECK_NO_FINDINGS', 'No findings from this check', 'No files or patterns for this check matched in the target.', {});
    }
  }

  const severityRank = { FAIL: 0, WARN: 1, PASS: 2 };
  findings.sort((a, b) => severityRank[a.severity] - severityRank[b.severity]);

  const counts = { fail: 0, warn: 0, pass: 0 };
  for (const f of findings) counts[f.severity.toLowerCase()]++;
  const exitCode = counts.fail > 0 ? 1 : 0;
  const checks = CHECKS.map((c) => {
    const stats = { id: c.id, name: c.name, fail: 0, warn: 0, pass: 0 };
    for (const f of findings) {
      if (f.check === c.id) stats[f.severity.toLowerCase()]++;
    }
    return stats;
  });

  return {
    tool: 'shopify-jan1-audit',
    version: VERSION,
    target: root,
    generatedAt: new Date().toISOString(),
    summary: {
      fail: counts.fail,
      warn: counts.warn,
      pass: counts.pass,
      exitCode,
      filesScanned: codeFiles.length,
      tomlFiles: tomlFiles.map((f) => f.rel),
      packageJsonFiles: packageFiles.length,
      hasExtensionsDir,
      prismaSchemas: prismaFiles.map((f) => f.rel),
      checks,
    },
    findings,
  };
}

// ---------------------------------------------------------------------------
// Renderers
// ---------------------------------------------------------------------------

function formatLocation(f) {
  if (!f.file) return 'n/a';
  return f.line ? `${f.file}:${f.line}` : f.file;
}

function renderTerminal(result, options = {}) {
  const useColor = !!options.useColor;
  const paint = (code, text) => (useColor ? `\x1b[${code}m${text}\x1b[0m` : text);
  const sevColor = { FAIL: '31', WARN: '33', PASS: '32' };
  const out = [];
  out.push(paint('1', `shopify-jan1-audit v${result.version}`));
  out.push(`Target: ${result.target}`);
  out.push(`Scanned: ${result.summary.filesScanned} code file(s), ${result.summary.tomlFiles.length} TOML config(s), ${result.summary.prismaSchemas.length} Prisma schema(s)`);
  out.push('');

  for (const sev of ['FAIL', 'WARN', 'PASS']) {
    const items = result.findings.filter((f) => f.severity === sev);
    if (!items.length) continue;
    out.push(paint(sevColor[sev], `${sev} (${items.length})`));
    for (const f of items) {
      const loc = f.file ? ` @ ${formatLocation(f)}` : '';
      out.push(`  [${f.check}] ${f.title}${loc}`);
      if (sev !== 'PASS') {
        if (f.detail) out.push(`      ${String(f.detail).replace(/\s*\n\s*/g, ' ')}`);
        if (f.fix) out.push(`      Fix: ${String(f.fix).replace(/\s*\n\s*/g, ' ')}`);
        if (f.ref) out.push(`      Ref: ${f.ref}`);
      }
    }
  }

  out.push('');
  const cleanNote = result.summary.fail === 0 ? ' (clean)' : '';
  out.push(`Summary: ${result.summary.fail} FAIL, ${result.summary.warn} WARN, ${result.summary.pass} PASS -> exit ${result.summary.exitCode}${cleanNote}`);
  out.push('Deadlines: 2026-12-08 network_access enforced on deploys | 2027-01-01 network_access delisting + expiring offline tokens | 2027-01-15 merchant admin warnings | 2027-01-16 api_version 2026-01 | 2027-03-31 Gadget shutdown | 2027-04-01 non-expiring token 403s');
  if (result.summary.fail || result.summary.warn) out.push('', 'Fix Kit for these findings (agent SKILL.md + patch templates, EUR 49 solo / EUR 99 agency): https://ackly.app/compliance/#kit'); // fix-kit-footer
  return out.join('\n') + '\n';
}

function renderFindingMarkdown(lines, f, index) {
  lines.push(`### ${index}. ${f.title}`);
  lines.push('');
  lines.push(`- **Severity:** ${f.severity}`);
  lines.push(`- **Check:** \`${f.check}\``);
  lines.push(`- **Code:** \`${f.code}\``);
  lines.push(`- **Location:** \`${formatLocation(f)}\``);
  if (f.deadline) lines.push(`- **Deadline:** ${f.deadline}`);
  if (f.ref) lines.push(`- **Reference:** ${f.ref}`);
  lines.push('');
  if (f.detail) {
    lines.push(String(f.detail));
    lines.push('');
  }
  if (f.fix) {
    lines.push('**Fix:**');
    lines.push('');
    lines.push('```text');
    lines.push(String(f.fix));
    lines.push('```');
    lines.push('');
  }
}

function renderMarkdown(result) {
  const s = result.summary;
  const lines = [];
  const verdict = s.fail > 0 ? `FAIL: ${s.fail} blocking finding(s)` : 'CLEAN: 0 blocking findings';
  lines.push('# Shopify Jan 1 2027 Compliance Audit');
  lines.push('');
  lines.push(`**Target:** \`${result.target}\``);
  lines.push(`**Generated:** ${result.generatedAt}`);
  lines.push(`**Result:** ${verdict} | ${s.warn} warning(s) | ${s.pass} passed check(s) | Exit code ${s.exitCode}`);
  lines.push('');
  lines.push('## Scope');
  lines.push('');
  lines.push(`- Code files scanned: ${s.filesScanned}`);
  lines.push(`- Shopify TOML configs: ${s.tomlFiles.length ? s.tomlFiles.map((f) => `\`${f}\``).join(', ') : 'none found'}`);
  lines.push(`- Storefront extensions directory: ${s.hasExtensionsDir ? 'present' : 'not found'}`);
  lines.push(`- Prisma schemas: ${s.prismaSchemas.length ? s.prismaSchemas.map((f) => `\`${f}\``).join(', ') : 'none found'}`);
  lines.push('');
  lines.push('## Summary by check');
  lines.push('');
  lines.push('| Check | FAIL | WARN | PASS |');
  lines.push('| --- | ---: | ---: | ---: |');
  for (const c of s.checks) lines.push(`| ${c.name} (\`${c.id}\`) | ${c.fail} | ${c.warn} | ${c.pass} |`);
  lines.push('');
  lines.push('## Deadlines');
  lines.push('');
  lines.push('| Date | Requirement |');
  lines.push('| --- | --- |');
  lines.push('| 8 Dec 2026 (in force) | Shopify rejects deploys without `[network_access]` `allowed_sources` for apps that run on the online store |');
  lines.push('| 1 Jan 2027 | `[network_access]` `allowed_sources` declared and released; expiring offline tokens in use for public apps |');
  lines.push('| 15 Jan 2027 | Merchant admin warnings for public apps still on non-expiring offline tokens |');
  lines.push('| 16 Jan 2027 | Webhook `api_version` 2026-01 leaves support |');
  lines.push('| 31 Mar 2027 | Gadget.dev platform shutdown |');
  lines.push('| 1 Apr 2027 | Admin API returns 403 for non-expiring offline tokens on public apps |');
  lines.push('');

  const sections = [
    ['FAIL', `Blocking findings (FAIL: ${s.fail})`],
    ['WARN', `Warnings (WARN: ${s.warn})`],
    ['PASS', `Passed checks (PASS: ${s.pass})`],
  ];
  for (const [sev, heading] of sections) {
    lines.push(`## ${heading}`);
    lines.push('');
    const items = result.findings.filter((f) => f.severity === sev);
    if (!items.length) {
      lines.push(sev === 'FAIL' ? 'No blocking findings.' : 'None.');
      lines.push('');
      continue;
    }
    items.forEach((f, idx) => renderFindingMarkdown(lines, f, idx + 1));
  }

  return lines.join('\n').replace(/\n{3,}/g, '\n\n').trimEnd() + '\n';
}

// ---------------------------------------------------------------------------
// CLI
// ---------------------------------------------------------------------------

function parseArgs(argv) {
  const opts = { target: null, format: 'terminal', help: false, version: false };
  for (const arg of argv) {
    if (arg === '--help' || arg === '-h') {
      opts.help = true;
    } else if (arg === '--version') {
      opts.version = true;
    } else if (arg === '--json') {
      if (opts.format === 'md') return { error: 'Choose either --json or --md, not both.' };
      opts.format = 'json';
    } else if (arg === '--md' || arg === '--markdown') {
      if (opts.format === 'json') return { error: 'Choose either --json or --md, not both.' };
      opts.format = 'md';
    } else if (arg.startsWith('-') && arg !== '-') {
      return { error: `Unknown option: ${arg}` };
    } else {
      if (opts.target !== null) return { error: `Unexpected extra argument: ${arg}` };
      opts.target = arg;
    }
  }
  return opts;
}

function main(argv) {
  const opts = parseArgs(argv);
  if (opts.error) {
    process.stderr.write(`shopify-jan1-audit: ${opts.error}\n\n${USAGE}\n`);
    process.exitCode = 2;
    return;
  }
  if (opts.help) {
    process.stdout.write(`${USAGE}\n`);
    process.exitCode = 0;
    return;
  }
  if (opts.version) {
    process.stdout.write(`${VERSION}\n`);
    process.exitCode = 0;
    return;
  }
  if (!opts.target) {
    process.stderr.write(`shopify-jan1-audit: missing target directory\n\n${USAGE}\n`);
    process.exitCode = 2;
    return;
  }
  const target = path.resolve(opts.target);
  let stat;
  try {
    stat = fs.statSync(target);
  } catch (err) {
    process.stderr.write(`shopify-jan1-audit: target not found: ${target}\n`);
    process.exitCode = 2;
    return;
  }
  if (!stat.isDirectory()) {
    process.stderr.write(`shopify-jan1-audit: target is not a directory: ${target}\n`);
    process.exitCode = 2;
    return;
  }

  const result = analyzeProject(target);
  let out;
  if (opts.format === 'json') out = JSON.stringify(result, null, 2) + '\n';
  else if (opts.format === 'md') out = renderMarkdown(result);
  else out = renderTerminal(result, { useColor: !!process.stdout.isTTY && !process.env.NO_COLOR });
  process.stdout.write(out);
  process.exitCode = result.summary.exitCode;
}

if (require.main === module) main(process.argv.slice(2));

module.exports = {
  VERSION,
  CHECKS,
  MAX_ORIGINS,
  parseToml,
  originProblem,
  analyzeProject,
  renderTerminal,
  renderMarkdown,
  parseArgs,
};
