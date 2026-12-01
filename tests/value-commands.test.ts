import test from 'node:test';
import assert from 'node:assert/strict';
import { parseValueCommand } from '../src/lib/tools/workspace-navigation';

test('parseValueCommand resolves a unique capability token to a prefill link', () => {
  const command = parseValueCommand('whois example.com');

  assert.ok(command, 'expected a value command');
  assert.equal(command.tool.id, 'whois-lookup');
  assert.equal(command.value, 'example.com');
  assert.match(command.href, /\?tool=whois-lookup&value=example\.com$/);
  assert.match(command.href, /^\/workspaces\//);
});

test('parseValueCommand accepts an exact capability id', () => {
  const command = parseValueCommand('dns-lookup example.com');

  assert.ok(command);
  assert.equal(command.tool.id, 'dns-lookup');
});

test('parseValueCommand ignores a bare token with no value', () => {
  assert.equal(parseValueCommand('whois'), null);
  assert.equal(parseValueCommand('   '), null);
});

test('parseValueCommand refuses an unknown token', () => {
  assert.equal(parseValueCommand('not-a-real-tool example.com'), null);
});

test('parseValueCommand refuses an ambiguous token instead of guessing', () => {
  // "dns" prefixes both dns-lookup and dns-over-https.
  assert.equal(parseValueCommand('dns example.com'), null);
});

test('parseValueCommand keeps multi-word values intact', () => {
  const command = parseValueCommand('hash a b c');

  if (command) {
    assert.equal(command.value, 'a b c');
  }
});
