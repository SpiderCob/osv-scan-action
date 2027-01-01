'use strict';

// spidercob-osv@1.0.0 treats any parseable querybatch response as results and replaces a missing --lock file with
// package.json, so validate both before the scanner does.
const { statSync, writeSync } = require('node:fs');
const https = require('node:https');
const path = require('node:path');

const isObject = (value) => value !== null && typeof value === 'object' && !Array.isArray(value);

function abort(message) {
  writeSync(2, `${message}\n`);
  process.exit(2);
}

function fail(reason) {
  abort(`OSV API error: ${reason}. The dependencies were not fully scanned; re-run the job once api.osv.dev is healthy.`);
}

function requireLockfile(lock) {
  // The scanner reads only up to the first "=" of --lock.
  if (lock.includes('=')) abort(`Unsupported lockfile path "${lock}": "=" is not allowed. Nothing was scanned.`);
  try {
    if (statSync(path.resolve(lock)).isFile()) return;
  } catch {}
  abort(`Lockfile not found: "${lock}" is missing or not a file. Nothing was scanned.`);
}

function validateBatch(body, queryCount) {
  let response;
  try {
    response = JSON.parse(body);
  } catch {
    fail('response is not valid JSON');
  }
  if (!Array.isArray(response?.results)) fail('response has no results array');
  const { results } = response;
  if (results.length !== queryCount) fail(`received ${results.length} results for ${queryCount} queries`);
  if (!results.every((result) => isObject(result) && (result.vulns === undefined || (Array.isArray(result.vulns) &&
    result.vulns.every((vuln) => typeof vuln?.id === 'string' && vuln.id))))) {
    fail('response contains a malformed result');
  }
}

const lockArg = process.argv.find((arg) => arg.startsWith('--lock='));
if (lockArg) requireLockfile(lockArg.slice('--lock='.length));

const request = https.request;
https.request = function guardedRequest(options, callback) {
  if (options?.path !== '/v1/querybatch') return request.apply(this, arguments);

  const sent = [];
  const req = request.call(this, options, (res) => {
    if (!(res.statusCode >= 200 && res.statusCode < 300)) fail(`HTTP ${res.statusCode}`);
    const received = [];
    res.on('data', (chunk) => received.push(Buffer.from(chunk)));
    res.on('end', () => validateBatch(Buffer.concat(received).toString(), JSON.parse(Buffer.concat(sent)).queries.length));
    callback(res);
  });
  const write = req.write;
  req.write = function recordedWrite(chunk, ...args) {
    sent.push(Buffer.from(chunk));
    return write.call(this, chunk, ...args);
  };
  return req;
};
