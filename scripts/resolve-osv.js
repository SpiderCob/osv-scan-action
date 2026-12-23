'use strict';

const { appendFile, readFile } = require('node:fs/promises');
const http = require('node:http');
const https = require('node:https');

const RANK = { UNKNOWN: 0, LOW: 1, MEDIUM: 2, HIGH: 3, CRITICAL: 4 };
const SEVERITIES = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'UNKNOWN'];
const hasOwn = (object, key) => Object.prototype.hasOwnProperty.call(object, key);
const METRICS = {
  AV: { N: 0.85, A: 0.62, L: 0.55, P: 0.20 },
  AC: { L: 0.77, H: 0.44 },
  PR: { N: 0.85, L: 0.62, H: 0.27 },
  UI: { N: 0.85, R: 0.62 },
  S: { U: false, C: true },
  C: { N: 0, L: 0.22, H: 0.56 },
  I: { N: 0, L: 0.22, H: 0.56 },
  A: { N: 0, L: 0.22, H: 0.56 },
};

function cvssV3Score(value) {
  if (typeof value === 'number' || (typeof value === 'string' && /^\d+(?:\.\d+)?$/.test(value.trim()))) {
    const score = Number(value);
    return score >= 0 && score <= 10 ? score : undefined;
  }
  if (typeof value !== 'string') return undefined;

  const [version, ...parts] = value.split('/');
  if (version !== 'CVSS:3.0' && version !== 'CVSS:3.1') return undefined;
  const base = Object.create(null);
  for (const part of parts) {
    const [key, metric, ...extra] = part.split(':');
    if (!hasOwn(METRICS, key)) continue;
    if (extra.length || hasOwn(base, key) || !hasOwn(METRICS[key], metric)) return undefined;
    base[key] = METRICS[key][metric];
    if (key === 'PR') base.privileges = metric;
  }
  if (!Object.keys(METRICS).every((key) => hasOwn(base, key))) return undefined;

  const iss = 1 - (1 - base.C) * (1 - base.I) * (1 - base.A);
  const impact = base.S ? 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15 : 6.42 * iss;
  if (impact <= 0) return 0;
  const privileges = base.S ? { N: 0.85, L: 0.68, H: 0.50 }[base.privileges] : base.PR;
  const exploitability = 8.22 * base.AV * base.AC * privileges * base.UI;
  const score = Math.min((impact + exploitability) * (base.S ? 1.08 : 1), 10);
  return Math.ceil(Math.round(score * 100000) / 10000) / 10;
}

function extractSeverity(advisory) {
  const label = advisory.database_specific?.severity;
  const normalized = typeof label === 'string' ? label.trim().toUpperCase() : '';
  let best = normalized === 'MODERATE' ? 'MEDIUM' : hasOwn(RANK, normalized) ? normalized : 'UNKNOWN';
  for (const item of advisory.severity ?? []) {
    if (item.type !== 'CVSS_V3') continue;
    const score = cvssV3Score(item.score);
    const severity = score >= 9 ? 'CRITICAL' : score >= 7 ? 'HIGH' : score >= 4 ? 'MEDIUM' : score > 0 ? 'LOW' : 'UNKNOWN';
    if (RANK[severity] > RANK[best]) best = severity;
  }
  return best;
}

function fixedVersions(advisory, packageName, ecosystem) {
  const affected = advisory.affected ?? [];
  const hasEcosystems = affected.some((entry) => entry.package?.ecosystem);
  const matches = affected.filter(({ package: pkg }) =>
    pkg?.name === packageName && (!hasEcosystems || pkg.ecosystem?.toLowerCase() === ecosystem));
  const versions = new Set();
  for (const entry of hasEcosystems || matches.length ? matches : affected) {
    for (const range of entry.ranges ?? []) {
      for (const event of range.events ?? []) {
        if (typeof event.fixed === 'string') versions.add(event.fixed);
      }
    }
  }
  return [...versions];
}

function requestAdvisory(url) {
  const endpoint = new URL(url);
  const client = endpoint.protocol === 'https:' ? https : http;
  return new Promise((resolve, reject) => {
    const timeoutMs = 15_000;
    const req = client.get(endpoint, (res) => {
      res.once('end', clearDeadline);
      res.once('close', clearDeadline);
      res.on('error', reject);
      const status = res.statusCode;
      if (status < 200 || status >= 300) {
        res.destroy();
        resolve({ ok: false, status });
        return;
      }
      res.setEncoding('utf8');
      let body = '';
      res.on('data', (chunk) => { body += chunk; });
      res.on('end', () => resolve({ ok: true, async json() { return JSON.parse(body); } }));
    });
    const onTimeout = () => req.destroy(new Error('OSV advisory request timed out after 15 seconds'));
    const deadline = setTimeout(onTimeout, timeoutMs).unref();
    const clearDeadline = () => clearTimeout(deadline);
    req.once('error', (error) => {
      clearDeadline();
      reject(error);
    });
    req.once('close', clearDeadline);
    req.setTimeout(timeoutMs, onTimeout);
  });
}

async function fetchAdvisory(id, baseUrl, fetchImpl) {
  try {
    const url = `${baseUrl.replace(/\/+$/, '')}/v1/vulns/${encodeURIComponent(id)}`;
    const response = await fetchImpl(url);
    if (!response.ok) throw new Error(`HTTP ${response.status}`);
    const advisory = await response.json();
    if (advisory?.id !== id) throw new Error('invalid advisory response');
    return advisory;
  } catch (error) {
    const detail = error.cause?.message ?? error.message;
    throw new Error(`Could not resolve OSV advisory ${id}: ${detail}`, { cause: error });
  }
}

async function resolveAdvisories(result, {
  baseUrl = 'https://api.osv.dev',
  fetchImpl = requestAdvisory,
  ecosystem = 'npm',
} = {}) {
  const normalizedEcosystem = ecosystem?.trim().toLowerCase();
  const scannedEcosystem = !normalizedEcosystem || normalizedEcosystem === 'auto' ? 'npm' : normalizedEcosystem;
  const ids = [...new Set(result.vulnerabilities.map(({ id }) => id))];
  const advisories = new Map();
  let next = 0;
  await Promise.all(Array.from({ length: Math.min(8, ids.length) }, async () => {
    while (next < ids.length) {
      const id = ids[next++];
      try {
        advisories.set(id, await fetchAdvisory(id, baseUrl, fetchImpl));
      } catch (error) {
        next = ids.length;
        throw error;
      }
    }
  }));

  return result.vulnerabilities.map((finding) => {
    const advisory = advisories.get(finding.id);
    return {
      ...finding,
      summary: advisory.summary ?? '',
      aliases: advisory.aliases ?? [],
      fixedVersions: fixedVersions(advisory, finding.package, scannedEcosystem),
      severity: extractSeverity(advisory),
    };
  }).sort((a, b) => RANK[b.severity] - RANK[a.severity]);
}

function summarize(vulnerabilities) {
  const counts = Object.fromEntries(SEVERITIES.map((severity) => [severity, 0]));
  for (const { severity } of vulnerabilities) counts[severity]++;
  return {
    vuln_count: vulnerabilities.length,
    highest_severity: SEVERITIES.find((severity) => counts[severity] > 0) ?? 'NONE',
    summary: SEVERITIES.filter((severity) => counts[severity] > 0)
      .map((severity) => `${counts[severity]} ${severity}`).join(', ') || 'No vulnerabilities found',
  };
}

async function main() {
  let result;
  try {
    result = JSON.parse(await readFile(process.argv[2], 'utf8'));
    if (!Array.isArray(result?.vulnerabilities) || result.vulnerabilities.some((finding) =>
      typeof finding?.id !== 'string' || !finding.id || typeof finding.package !== 'string')) {
      throw new Error('expected a vulnerabilities array with finding IDs and package names');
    }
  } catch (error) {
    console.error(`Could not read spidercob-osv JSON: ${error.message}`);
    return process.env.SCAN_EXIT === '1' ? 1 : 2;
  }

  const vulnerabilities = await resolveAdvisories(result, { baseUrl: process.env.OSV_BASE_URL, ecosystem: 'npm' });
  const outputs = summarize(vulnerabilities);
  console.log(`OSV scan: ${outputs.summary}`);
  for (const finding of vulnerabilities) {
    const details = finding.summary ? `: ${finding.summary}` : '';
    const fixes = finding.fixedVersions.length ? ` (fixed in ${finding.fixedVersions.join(', ')})` : '';
    console.log(`  ${finding.severity} ${finding.package}@${finding.version} ${finding.id}${details}${fixes}`.replace(/[\r\n]+/g, ' '));
  }
  if (process.env.GITHUB_OUTPUT) {
    await appendFile(process.env.GITHUB_OUTPUT, Object.entries(outputs).map(([key, value]) => `${key}=${value}\n`).join(''));
  }

  const failOn = process.env.FAIL_ON?.trim().toUpperCase() || 'HIGH';
  const threshold = hasOwn(RANK, failOn) && failOn !== 'UNKNOWN' ? RANK[failOn] : RANK.HIGH;
  return failOn !== 'NONE' && vulnerabilities.some(({ severity }) => RANK[severity] >= threshold) ? 1 : 0;
}

if (require.main === module) {
  main().then((exitCode) => {
    process.exitCode = exitCode;
  }).catch((error) => {
    console.error(error.message);
    process.exitCode = 2;
  });
}

module.exports = { cvssV3Score, extractSeverity, resolveAdvisories };
