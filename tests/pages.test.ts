import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { appPages, searchAppPages } from '../src/lib/pages';
import sitemap from '../src/app/sitemap';

/**
 * Palette page coverage.
 *
 * Workspaces and capabilities are searchable because they come from the tool
 * registry. Plain routes have no registry, so they are listed by hand and these
 * tests keep that list honest: a new console page must be added, and a removed
 * page must not stay behind as a dead palette entry.
 */

const consoleDir = path.join(process.cwd(), 'src', 'app', '(app)');

function collectPageRoutes(dir: string): string[] {
  const entries = fs.readdirSync(dir, { withFileTypes: true });
  const routes: string[] = [];
  for (const entry of entries) {
    const fullPath = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      // Dynamic segments cannot be enumerated statically and are covered by the
      // workspace registry instead.
      if (entry.name.startsWith('[')) continue;
      routes.push(...collectPageRoutes(fullPath));
    } else if (entry.name === 'page.tsx') {
      const relative = path.relative(consoleDir, path.dirname(fullPath)).replace(/\\/g, '/');
      routes.push(relative ? `/${relative}` : '/');
    }
  }
  return routes;
}

test('every console page is reachable from the command palette', () => {
  const documented = new Set(appPages.map((page) => page.href));
  for (const route of collectPageRoutes(consoleDir)) {
    assert.ok(documented.has(route), `${route} has a page but no appPages entry in src/lib/pages.ts`);
  }
});

test('every palette page entry resolves to a real page', () => {
  const routes = new Set(collectPageRoutes(consoleDir));
  for (const page of appPages) {
    assert.ok(routes.has(page.href), `appPages lists ${page.href} but no page.tsx exists`);
  }
});

test('every palette page entry is advertised in the sitemap', () => {
  const advertised = new Set(sitemap().map((entry) => new URL(entry.url).pathname));
  for (const page of appPages) {
    assert.ok(advertised.has(page.href), `${page.href} is missing from the sitemap`);
  }
});

test('palette page entries are unique and searchable', () => {
  const hrefs = new Set<string>();
  for (const page of appPages) {
    assert.ok(!hrefs.has(page.href), `duplicate palette entry ${page.href}`);
    hrefs.add(page.href);
    assert.ok(page.name.length > 0, `${page.href} needs a name`);
    assert.ok(page.description.length > 0, `${page.href} needs a description`);
  }
});

test('an empty query returns no page results', () => {
  assert.deepEqual(searchAppPages(''), []);
  assert.deepEqual(searchAppPages('   '), []);
});

test('page search matches names, descriptions, keywords, and paths', () => {
  assert.equal(searchAppPages('settings')[0]?.href, '/settings');
  assert.equal(searchAppPages('changelog')[0]?.href, '/changelog');
  assert.ok(searchAppPages('pdf').some((page) => page.href === '/reports'));
  assert.ok(searchAppPages('/docs').some((page) => page.href === '/docs'));
  assert.deepEqual(searchAppPages('zzzz-no-such-page'), []);
});
