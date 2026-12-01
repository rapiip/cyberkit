import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { apiEndpoints, apiGroups, getApiEndpoint } from '../src/lib/api-catalog';
import { changelog, changeKindBadge, changeKindLabel } from '../src/lib/changelog';

/**
 * Documentation drift guards.
 *
 * The API reference and changelog are generated from data modules, so the risk
 * is not a stale page but a stale catalogue: a new endpoint shipping
 * undocumented, or a documented endpoint that no longer exists.
 */

const apiDir = path.join(process.cwd(), 'src', 'app', 'api');

function collectRouteFiles(dir: string): string[] {
  const entries = fs.readdirSync(dir, { withFileTypes: true });
  const files: string[] = [];
  for (const entry of entries) {
    const fullPath = path.join(dir, entry.name);
    if (entry.isDirectory()) files.push(...collectRouteFiles(fullPath));
    else if (entry.name === 'route.ts') files.push(fullPath);
  }
  return files;
}

function routePath(file: string) {
  const relative = path.relative(apiDir, path.dirname(file)).replace(/\\/g, '/');
  return `/api/${relative}`;
}

function exportedMethods(file: string) {
  const source = fs.readFileSync(file, 'utf8');
  return Array.from(source.matchAll(/export async function (GET|POST|PUT|PATCH|DELETE)\b/g), (match) => match[1]);
}

test('every API route is documented', () => {
  const documented = new Set(apiEndpoints.map((endpoint) => endpoint.path));
  for (const file of collectRouteFiles(apiDir)) {
    const route = routePath(file);
    assert.ok(documented.has(route), `${route} exists but is missing from src/lib/api-catalog.ts`);
  }
});

test('every documented endpoint resolves to a route file', () => {
  for (const endpoint of apiEndpoints) {
    const file = path.join(apiDir, ...endpoint.path.replace(/^\/api\//, '').split('/'), 'route.ts');
    assert.ok(fs.existsSync(file), `${endpoint.path} is documented but has no route.ts`);
  }
});

test('documented methods match the exported handlers', () => {
  for (const endpoint of apiEndpoints) {
    const file = path.join(apiDir, ...endpoint.path.replace(/^\/api\//, '').split('/'), 'route.ts');
    const actual = exportedMethods(file).sort();
    const documented = [...endpoint.methods].sort();
    assert.deepEqual(documented, actual, `${endpoint.path} documents ${documented.join('/')} but exports ${actual.join('/')}`);
  }
});

test('every endpoint belongs to exactly one documentation group', () => {
  const grouped = apiGroups.flatMap((group) => group.paths);
  assert.equal(new Set(grouped).size, grouped.length, 'a path is listed in more than one group');
  for (const endpoint of apiEndpoints) {
    assert.ok(grouped.includes(endpoint.path), `${endpoint.path} is not listed in any apiGroups entry`);
  }
  for (const groupPath of grouped) {
    assert.ok(getApiEndpoint(groupPath), `apiGroups references unknown path ${groupPath}`);
  }
});

test('endpoint documentation is complete enough to be usable', () => {
  for (const endpoint of apiEndpoints) {
    assert.ok(endpoint.summary.length > 20, `${endpoint.path} needs a real summary`);
    assert.ok(endpoint.returns.length > 0, `${endpoint.path} lists no response fields`);
    assert.ok(endpoint.notes.length > 0, `${endpoint.path} explains no behaviour`);
    for (const parameter of endpoint.parameters) {
      assert.ok(parameter.description.length > 0, `${endpoint.path}:${parameter.name} has no description`);
    }
    if (endpoint.methods.some((method) => method === 'POST' || method === 'PUT')) {
      assert.ok(endpoint.example.length > 0, `${endpoint.path} accepts a body but has no example`);
      assert.doesNotThrow(() => JSON.parse(endpoint.example), `${endpoint.path} example is not valid JSON`);
    }
  }
});

test('changelog entries are ordered, dated, and use known kinds', () => {
  assert.ok(changelog.length > 0, 'changelog must not be empty');
  const versions = new Set<string>();
  let previousDate = Infinity;

  for (const entry of changelog) {
    assert.match(entry.version, /^\d+\.\d+\.\d+$/, `${entry.version} is not semver`);
    assert.ok(!versions.has(entry.version), `duplicate changelog version ${entry.version}`);
    versions.add(entry.version);

    const timestamp = Date.parse(entry.date);
    assert.equal(Number.isNaN(timestamp), false, `${entry.version} has an unparseable date`);
    assert.ok(timestamp <= previousDate, `${entry.version} is out of order; newest must come first`);
    previousDate = timestamp;

    assert.ok(entry.summary.length > 10, `${entry.version} needs a summary`);
    assert.ok(entry.changes.length > 0, `${entry.version} lists no changes`);
    for (const change of entry.changes) {
      assert.ok(changeKindLabel[change.kind], `${entry.version} uses unknown change kind ${change.kind}`);
      assert.match(changeKindBadge[change.kind], /^badge-(cyan|green|purple|amber|red)$/);
      assert.ok(change.text.length > 10, `${entry.version} has a change with no description`);
    }
  }
});
