import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { securityLabs, getLabById } from '../src/lib/labs';
import { useLabProgressStore } from '../src/lib/store/labs';
import sitemap from '../src/app/sitemap';

const labsDir = path.join(process.cwd(), 'src', 'app', '(app)', 'labs');
const CYBER_TOKENS = ['red', 'amber', 'cyan', 'pink', 'blue', 'green', 'purple'];

test('lab registry uses unique ids and non-empty metadata', () => {
  const ids = new Set<string>();
  for (const lab of securityLabs) {
    assert.ok(lab.id.length > 0, 'lab id must not be empty');
    assert.ok(!ids.has(lab.id), `duplicate lab id: ${lab.id}`);
    ids.add(lab.id);
    assert.ok(lab.name.length > 0, `${lab.id} needs a name`);
    assert.ok(lab.description.length > 0, `${lab.id} needs a description`);
    assert.ok(lab.topics.length > 0, `${lab.id} needs at least one topic`);
    assert.ok(['Beginner', 'Intermediate', 'Advanced'].includes(lab.difficulty), `${lab.id} has an unknown difficulty`);
  }
});

test('lab accent classes reference a defined palette token', () => {
  for (const lab of securityLabs) {
    const token = /text-cyber-([a-z]+)/.exec(lab.accentClass)?.[1];
    assert.ok(token, `${lab.id} accent class is missing a text-cyber-* token`);
    assert.ok(CYBER_TOKENS.includes(token), `${lab.id} uses undefined palette token: ${token}`);
  }
});

test('every lab in the registry has a route page', () => {
  for (const lab of securityLabs) {
    const pagePath = path.join(labsDir, lab.id, 'page.tsx');
    assert.ok(fs.existsSync(pagePath), `missing route page for lab ${lab.id}: ${pagePath}`);
  }
});

test('getLabById resolves known ids and rejects unknown ones', () => {
  assert.equal(getLabById('idor')?.name, 'IDOR Lab');
  assert.equal(getLabById('does-not-exist'), undefined);
});

test('sitemap lists every lab route', () => {
  const urls = sitemap().map((entry) => new URL(entry.url).pathname);
  for (const lab of securityLabs) {
    assert.ok(urls.includes(`/labs/${lab.id}`), `sitemap is missing /labs/${lab.id}`);
  }
});

test('lab progress store records completion once and resets', () => {
  const store = useLabProgressStore.getState();
  store.resetProgress();
  assert.deepEqual(useLabProgressStore.getState().completed, []);
  assert.equal(useLabProgressStore.getState().isComplete('idor'), false);

  useLabProgressStore.getState().markComplete('idor');
  useLabProgressStore.getState().markComplete('idor');
  assert.deepEqual(useLabProgressStore.getState().completed, ['idor']);
  assert.equal(useLabProgressStore.getState().isComplete('idor'), true);

  useLabProgressStore.getState().markComplete('dom-xss');
  assert.deepEqual(useLabProgressStore.getState().completed, ['idor', 'dom-xss']);

  useLabProgressStore.getState().resetProgress();
  assert.deepEqual(useLabProgressStore.getState().completed, []);
});
