'use strict';

const assert = require('node:assert/strict');
const { execFile } = require('node:child_process');
const { mkdtemp, readFile, rm, writeFile } = require('node:fs/promises');
const { createServer } = require('node:http');
const { tmpdir } = require('node:os');
const path = require('node:path');
const { test } = require('node:test');
const { promisify } = require('node:util');
const { cvssV3Score, extractSeverity, resolveAdvisories } = require('../scripts/resolve-osv');

const run = promisify(execFile);
const script = path.resolve(__dirname, '../scripts/resolve-osv.js');
const highVector = 'CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H';
const mediumVector = 'CVSS:3.0/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N';
const high = { id: 'GHSA-high', severity: [{ type: 'CVSS_V3', score: highVector }] };
const medium = {
  id: 'GHSA-medium',
  severity: [{ type: 'CVSS_V3', score: mediumVector }],
  database_specific: { severity: 'MODERATE' },
};
const unknown = { id: 'GHSA-unknown', database_specific: { severity: 'NONE' } };

function finding(id, packageName = 'lodash') {
  return { id, package: packageName, version: '4.17.11', severity: 'UNKNOWN', summary: '' };
}

async function mockOSV(t, advisories) {
  const requests = [];
  const server = createServer((req, res) => {
    const prefix = '/v1/vulns/';
    assert.equal(req.method, 'GET');
    assert.ok(req.url.startsWith(prefix));
    const id = decodeURIComponent(req.url.slice(prefix.length));
    requests.push(id);
    if (id === 'GHSA-network-error') {
      req.socket.destroy();
      return;
    }
    const advisory = advisories.find((entry) => entry.id === id);
    res.writeHead(advisory ? 200 : 503, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify(advisory ?? { message: 'Unavailable' }));
  });
  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', resolve);
  });
  t.after(() => new Promise((resolve, reject) => server.close((error) => error ? reject(error) : resolve())));
  return { baseUrl: `http://127.0.0.1:${server.address().port}`, requests };
}

async function runResolver(t, scan, env = {}) {
  const dir = await mkdtemp(path.join(tmpdir(), 'resolve-osv-test-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const scanPath = path.join(dir, 'scan.json');
  const outputPath = path.join(dir, 'github-output');
  if (scan !== undefined) await writeFile(scanPath, typeof scan === 'string' ? scan : JSON.stringify(scan));
  await writeFile(outputPath, 'existing=value\n');
  const { code = 0, stdout, stderr } = await run(process.execPath, [script, scanPath], {
    env: { ...process.env, FAIL_ON: '', OSV_BASE_URL: '', SCAN_EXIT: '0', GITHUB_OUTPUT: outputPath, ...env },
  }).catch((error) => {
    if (typeof error.code !== 'number') throw error;
    return error;
  });
  const outputs = Object.fromEntries((await readFile(outputPath, 'utf8')).trim().split('\n')
    .map((line) => line.split('=')));
  return { code, stdout, stderr, outputs };
}

test('scores CVSS v3.0 and v3.1 base vectors and rejects unsupported or malformed scores', () => {
  assert.equal(cvssV3Score(highVector), 7.2);
  assert.equal(cvssV3Score(mediumVector), 4.3);
  assert.equal(cvssV3Score('CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H/E:P'), 9.9);
  assert.equal(cvssV3Score('CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N'), 0);
  assert.equal(cvssV3Score('CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H'), undefined);
  assert.equal(cvssV3Score('CVSS:3.1/AV:N/AV:P/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H'), undefined);
  assert.equal(cvssV3Score('CVSS:4.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H'), undefined);
});

test('selects the highest known severity across numeric, vector, and database values', () => {
  for (const [score, severity] of [[9, 'CRITICAL'], ['7.0', 'HIGH'], [4, 'MEDIUM'], [0.1, 'LOW'], [0, 'UNKNOWN']]) {
    assert.equal(extractSeverity({ severity: [{ type: 'CVSS_V3', score }] }), severity);
  }
  assert.equal(extractSeverity({ ...high, database_specific: { severity: 'critical' } }), 'CRITICAL');
  assert.equal(extractSeverity({ ...high, database_specific: { severity: 'MODERATE' } }), 'HIGH');
  assert.equal(extractSeverity({ ...medium, severity: [{ type: 'CVSS_V3', score: '3.1' }] }), 'MEDIUM');
  assert.equal(extractSeverity({ severity: [{ type: 'CVSS_V3', score: '9.8-invalid' }] }), 'UNKNOWN');
});

test('hydrates package-specific fixes, falls back when no affected package matches, and fetches once per ID', async (t) => {
  const makeRange = (fixed) => ({ events: [{ introduced: '0' }, { fixed }] });
  const osv = await mockOSV(t, [{
    ...high,
    summary: 'Full advisory summary',
    aliases: ['CVE-example'],
    affected: [
      { package: { name: 'lodash' }, ranges: [makeRange('4.17.21'), makeRange('4.17.21')] },
      { package: { name: 'other' }, ranges: [makeRange('2.0.0')] },
    ],
  }, medium]);
  const vulnerabilities = await resolveAdvisories({
    vulnerabilities: [finding(medium.id), finding(high.id), finding(high.id, 'fallback')],
  }, osv);
  assert.deepEqual(osv.requests.sort(), [high.id, medium.id]);
  assert.deepEqual(vulnerabilities.map(({ severity }) => severity), ['HIGH', 'HIGH', 'MEDIUM']);
  assert.deepEqual(vulnerabilities[0], {
    ...finding(high.id),
    severity: 'HIGH',
    summary: 'Full advisory summary',
    aliases: ['CVE-example'],
    fixedVersions: ['4.17.21'],
  });
  assert.deepEqual(vulnerabilities[1].fixedVersions, ['4.17.21', '2.0.0']);
});

test('only lists fixes for the scanned package and ecosystem', async (t) => {
  const affected = [
    ['pubnub', 'npm', '9.11.0'],
    ['pubnub', 'PyPI', '10.0.0'],
    ['pubnub', undefined, '11.0.0'],
    ['other', 'npm', '12.0.0'],
  ].map(([name, ecosystem, fixed]) => ({
    package: { name, ecosystem },
    ranges: [{ events: [{ fixed }] }],
  }));
  const { baseUrl } = await mockOSV(t, [{ ...high, affected }]);
  const scan = { vulnerabilities: [finding(high.id, 'pubnub')] };
  for (const [ecosystem, expected] of [
    [undefined, ['9.11.0']], ['', ['9.11.0']], ['auto', ['9.11.0']], ['NPM', ['9.11.0']], ['pypi', ['10.0.0']], ['cargo', []],
  ]) {
    const [vulnerability] = await resolveAdvisories(scan, { baseUrl, ecosystem });
    assert.deepEqual(vulnerability.fixedVersions, expected, `ecosystem: ${ecosystem}`);
  }

  const result = await runResolver(t, scan, { ECOSYSTEM: 'pypi', OSV_BASE_URL: baseUrl });
  assert.equal(result.code, 1);
  assert.match(result.stdout, /fixed in 9\.11\.0\)/);
});

test('limits concurrent detail fetches with an injected fetch implementation', async () => {
  let pending = 0;
  let peak = 0;
  const vulnerabilities = Array.from({ length: 20 }, (_, i) => finding(`GHSA-${i}`));
  const result = await resolveAdvisories({ vulnerabilities }, {
    async fetchImpl(url) {
      peak = Math.max(peak, ++pending);
      await new Promise(setImmediate);
      pending--;
      return { ok: true, async json() { return { id: url.split('/').at(-1) }; } };
    },
  });
  assert.ok(peak > 1 && peak < vulnerabilities.length);
  assert.equal(result.length, vulnerabilities.length);
});

test('enforces a 15 second deadline even while receiving the advisory body', async (t) => {
  let expire;
  const setRealTimeout = globalThis.setTimeout;
  t.mock.method(globalThis, 'setTimeout', (callback, delay, ...args) => {
    if (delay === 15_000) expire = callback;
    return setRealTimeout(callback, delay, ...args);
  });

  let respond;
  const started = new Promise((resolve) => { respond = resolve; });
  const server = createServer((req, res) => {
    res.write('{"id":');
    respond(res);
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  t.after(() => new Promise((resolve) => server.close(resolve)));

  const result = resolveAdvisories({ vulnerabilities: [finding(high.id)] }, {
    baseUrl: `http://127.0.0.1:${server.address().port}`,
  });
  const response = await started;
  expire?.();
  response.end(`"${high.id}"}`);
  await assert.rejects(result, /OSV advisory request timed out after 15 seconds/);
});

test('scanner JSON from a vulnerable lodash lockfile fails only at or below highest resolved severity', async (t) => {
  const { baseUrl, requests } = await mockOSV(t, [high, medium]);
  const scan = { scannedFile: 'package-lock.json', packagesScanned: 1, vulnerabilities: [finding(medium.id), finding(high.id)] };
  for (const [failOn, expected] of [['', 1], ['high', 1], ['MEDIUM', 1], ['LOW', 1], ['CRITICAL', 0], ['NONE', 0]]) {
    await t.test(failOn || 'default HIGH', async (t) => {
      const result = await runResolver(t, scan, { FAIL_ON: failOn, OSV_BASE_URL: baseUrl });
      assert.equal(result.code, expected);
      assert.equal(result.stderr, '');
      assert.match(result.stdout, /OSV scan: 1 HIGH, 1 MEDIUM\n  HIGH lodash@4\.17\.11 GHSA-high/);
      assert.deepEqual(result.outputs, {
        existing: 'value', vuln_count: '2', highest_severity: 'HIGH', summary: '1 HIGH, 1 MEDIUM',
      });
    });
  }
  assert.equal(requests.length, 12);
});

test('scanner JSON from a clean lockfile exits successfully with NONE and skips lookups', async (t) => {
  const { baseUrl, requests } = await mockOSV(t, []);
  const result = await runResolver(t, { scannedFile: 'package-lock.json', packagesScanned: 1, vulnerabilities: [] }, {
    OSV_BASE_URL: baseUrl,
  });
  assert.equal(result.code, 0);
  assert.equal(result.stderr, '');
  assert.equal(result.stdout, 'OSV scan: No vulnerabilities found\n');
  assert.deepEqual(result.outputs, {
    existing: 'value', vuln_count: '0', highest_severity: 'NONE', summary: 'No vulnerabilities found',
  });
  assert.deepEqual(requests, []);
});

test('a finding with no known severity is UNKNOWN, not NONE, and does not meet HIGH', async (t) => {
  const { baseUrl } = await mockOSV(t, [unknown]);
  const result = await runResolver(t, { vulnerabilities: [finding(unknown.id)] }, { OSV_BASE_URL: baseUrl, FAIL_ON: 'HIGH' });
  assert.equal(result.code, 0);
  assert.equal(result.stderr, '');
  assert.deepEqual(result.outputs, {
    existing: 'value', vuln_count: '1', highest_severity: 'UNKNOWN', summary: '1 UNKNOWN',
  });
});

test('HTTP and network errors fail the scan without reporting success outputs', async (t) => {
  const { baseUrl } = await mockOSV(t, []);
  for (const id of ['GHSA-http-error', 'GHSA-network-error']) {
    const result = await runResolver(t, { vulnerabilities: [finding(id)] }, { OSV_BASE_URL: baseUrl });
    assert.equal(result.code, 2);
    const prefix = `Could not resolve OSV advisory ${id}: `;
    assert.ok(result.stderr.startsWith(prefix));
    const diagnostic = result.stderr.slice(prefix.length).trim();
    assert.ok(diagnostic.length > 0);
    if (id === 'GHSA-http-error') assert.equal(diagnostic, 'HTTP 503');
    assert.equal(result.stdout, '');
    assert.deepEqual(result.outputs, { existing: 'value' });
  }
});

test('missing, malformed, and invalid scanner JSON fail with a diagnostic and preserve a nonzero scan status', async (t) => {
  for (const [scan, scanExit, expected] of [[undefined, '0', 2], ['{', '1', 1], [{}, '0', 2]]) {
    const result = await runResolver(t, scan, { SCAN_EXIT: scanExit });
    assert.equal(result.code, expected);
    assert.match(result.stderr, /Could not read spidercob-osv JSON/);
    assert.equal(result.stdout, '');
    assert.deepEqual(result.outputs, { existing: 'value' });
  }
});
