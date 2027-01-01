'use strict';

const assert = require('node:assert/strict');
const { execFile } = require('node:child_process');
const { chmod, mkdir, mkdtemp, readFile, rm, writeFile } = require('node:fs/promises');
const { tmpdir } = require('node:os');
const path = require('node:path');
const { test } = require('node:test');
const { promisify } = require('node:util');

const run = promisify(execFile);
const root = path.resolve(__dirname, '..');

// Sends querybatch the way spidercob-osv@1.0.0 does, ignoring the status and defaulting missing results.
const scanner = `
const https = require('https');
const body = JSON.stringify({ queries: [{ version: '1.0.0' }, { version: '2.0.0' }] });
const req = https.request({ hostname: 'api.osv.dev', path: '/v1/querybatch', method: 'POST' }, (res) => {
  let data = '';
  res.on('data', (chunk) => (data += chunk));
  res.on('end', () => {
    JSON.parse(data).results;
    console.log(JSON.stringify({ vulnerabilities: [] }));
  });
});
req.write(body);
req.end();
`;

const fakeHttps = `
const { EventEmitter } = require('node:events');
require('node:https').request = (options, callback) => {
  const req = new EventEmitter();
  req.write = () => true;
  req.end = () => process.nextTick(() => {
    const res = new EventEmitter();
    res.statusCode = Number(process.env.FAKE_STATUS);
    callback(res);
    res.emit('data', Buffer.from(process.env.FAKE_BODY));
    res.emit('end');
  });
  return req;
};
`;

async function runAction(t, status, body, { lock = '', files = {} } = {}) {
  const dir = await mkdtemp(path.join(tmpdir(), 'guard osv test-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const action = await readFile(path.join(root, 'action.yml'), 'utf8');
  const script = action.split('      run: |\n')[1].replace(/^ {8}/gm, '');
  await mkdir(path.join(dir, 'bin'));
  await writeFile(path.join(dir, 'scanner.js'), scanner);
  await writeFile(path.join(dir, 'fake-https.js'), fakeHttps);
  await writeFile(path.join(dir, 'bin', 'npm'), `#!/bin/sh
mkdir -p "$3/node_modules/spidercob-osv/bin"
cp "$FAKE_SCANNER" "$3/node_modules/spidercob-osv/bin/cli.js"
`);
  await chmod(path.join(dir, 'bin', 'npm'), 0o755);
  await writeFile(path.join(dir, 'output'), '');
  for (const [name, content] of Object.entries(files)) {
    await mkdir(path.dirname(path.join(dir, name)), { recursive: true });
    await writeFile(path.join(dir, name), content);
  }
  const { code = 0, stdout, stderr } = await run('bash', ['--noprofile', '--norc', '-eo', 'pipefail', '-c', script], {
    cwd: dir,
    env: {
      ...process.env,
      PATH: `${path.join(dir, 'bin')}${path.delimiter}${process.env.PATH}`,
      NODE_OPTIONS: `--require "${path.join(dir, 'fake-https.js')}"`,
      RUNNER_TEMP: dir,
      GITHUB_OUTPUT: path.join(dir, 'output'),
      ACTION_PATH: root,
      FAIL_ON: 'HIGH',
      LOCK: lock,
      ECOSYSTEM: 'auto',
      FAKE_SCANNER: path.join(dir, 'scanner.js'),
      FAKE_STATUS: String(status),
      FAKE_BODY: body,
    },
  }).catch((error) => {
    if (typeof error.code !== 'number') throw error;
    return error;
  });
  return { code, stdout, stderr, output: await readFile(path.join(dir, 'output'), 'utf8') };
}

test('a valid clean querybatch response passes', async (t) => {
  const result = await runAction(t, 200, JSON.stringify({ results: [{}, { vulns: [] }] }));
  assert.equal(result.code, 0, result.stderr);
  assert.match(result.output, /^vuln_count=0\nhighest_severity=NONE\n/);
});

test('unusable querybatch responses fail without reporting a clean scan', async (t) => {
  const clean = JSON.stringify({ results: [{}, {}] });
  for (const [name, status, body, reason] of [
    ['HTTP 503', 503, '{"code":14,"message":"unavailable"}', /HTTP 503/],
    ['non-2xx with plausible results', 429, clean, /HTTP 429/],
    ['redirect', 302, clean, /HTTP 302/],
    ['invalid JSON', 200, '<html>', /not valid JSON/],
    ['null body', 200, 'null', /no results array/],
    ['missing results', 200, '{}', /no results array/],
    ['non-array results', 200, '{"results":{}}', /no results array/],
    ['too few results', 200, '{"results":[{}]}', /1 results for 2 queries/],
    ['too many results', 200, '{"results":[{},{},{}]}', /3 results for 2 queries/],
    ['null result', 200, '{"results":[{},null]}', /malformed result/],
    ['array result', 200, '{"results":[{},[]]}', /malformed result/],
    ['non-array vulns', 200, '{"results":[{},{"vulns":{}}]}', /malformed result/],
    ['vuln without an ID', 200, '{"results":[{},{"vulns":[{}]}]}', /malformed result/],
  ]) {
    await t.test(name, async (t) => {
      const result = await runAction(t, status, body);
      assert.equal(result.code, 2, result.stderr);
      assert.match(result.stderr, /OSV API error: /);
      assert.match(result.stderr, reason);
      assert.doesNotMatch(result.stdout, /No vulnerabilities found/);
      assert.equal(result.output, '');
    });
  }
});

test('a missing or unusable lock input fails without scanning the fallback manifest', async (t) => {
  const clean = JSON.stringify({ results: [{}, {}] });
  const files = { 'package.json': '{}', 'sub/keep': '', 'a=b.json': '{}' };
  for (const [name, lock, reason] of [
    ['missing file', './absent-lock.json', /Lockfile not found: "\.\/absent-lock\.json"/],
    ['directory', 'sub', /Lockfile not found: "sub"/],
    ['path containing "="', 'a=b.json', /Unsupported lockfile path "a=b\.json"/],
  ]) {
    await t.test(name, async (t) => {
      const result = await runAction(t, 200, clean, { lock, files });
      assert.equal(result.code, 2, result.stderr);
      assert.match(result.stderr, reason);
      assert.doesNotMatch(result.stdout, /No vulnerabilities found/);
      assert.equal(result.output, '');
    });
  }
});

test('an existing lock input with spaces in its path is scanned', async (t) => {
  const lock = 'my app/package-lock.json';
  const result = await runAction(t, 200, JSON.stringify({ results: [{}, {}] }), { lock, files: { [lock]: '{}' } });
  assert.equal(result.code, 0, result.stderr);
  assert.match(result.output, /^vuln_count=0\n/);
});
