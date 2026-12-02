import test from 'node:test';
import assert from 'node:assert/strict';
import { validateImportedCyberKitData } from '../src/lib/store';

const report = {
  id: 'r1',
  title: 'Audit',
  target: 'https://example.com',
  content: '# Report',
  format: 'markdown',
  toolsUsed: ['audit'],
  createdAt: new Date().toISOString(),
  updatedAt: new Date().toISOString(),
};

test('validateImportedCyberKitData accepts valid export shape', () => {
  const data = validateImportedCyberKitData({
    history: [],
    favorites: ['base64'],
    reports: [report],
    exportedAt: new Date().toISOString(),
  });

  assert.equal(data.version, 1);
  assert.deepEqual(data.favorites, ['base64']);
  assert.equal(data.reports.length, 1);
});

test('validateImportedCyberKitData caps and deduplicates favorites', () => {
  const data = validateImportedCyberKitData({
    history: [],
    favorites: ['base64', 'base64', ...Array.from({ length: 150 }, (_, index) => `tool-${index}`), 'x'.repeat(101)],
    reports: [],
  });

  assert.equal(data.favorites.length, 100);
  assert.equal(data.favorites[0], 'base64');
  assert.equal(data.favorites.includes('x'.repeat(101)), false);
});

test('validateImportedCyberKitData rejects malformed reports', () => {
  assert.throws(
    () =>
      validateImportedCyberKitData({
        history: [],
        favorites: [],
        reports: [{ ...report, toolsUsed: 'audit' }],
      }),
    /invalid reports/i
  );
});
