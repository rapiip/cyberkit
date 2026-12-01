import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import sitemap from '../src/app/sitemap';

/**
 * Route metadata coverage.
 *
 * Console pages are statically prerendered, so a missing `metadata` export ships
 * the site-wide default title and description to crawlers and to browser tabs.
 * These tests keep the gap closed without needing to render every page.
 */

const appDir = path.join(process.cwd(), 'src', 'app');
const consoleDir = path.join(appDir, '(app)');

function collectPageFiles(dir: string): string[] {
  const entries = fs.readdirSync(dir, { withFileTypes: true });
  const files: string[] = [];
  for (const entry of entries) {
    const fullPath = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      files.push(...collectPageFiles(fullPath));
    } else if (entry.name === 'page.tsx') {
      files.push(fullPath);
    }
  }
  return files;
}

function relative(file: string) {
  return path.relative(process.cwd(), file).replace(/\\/g, '/');
}

test('every console page exports its own metadata', () => {
  const pages = collectPageFiles(consoleDir);
  assert.ok(pages.length > 0, 'expected to find console pages');

  for (const page of pages) {
    const source = fs.readFileSync(page, 'utf8');
    const hasMetadata =
      /export const metadata\b/.test(source) || /export async function generateMetadata\b/.test(source);
    assert.ok(hasMetadata, `${relative(page)} does not export metadata or generateMetadata`);
  }
});

test('every page with metadata declares a canonical URL', () => {
  for (const page of collectPageFiles(consoleDir)) {
    const source = fs.readFileSync(page, 'utf8');
    if (!/export const metadata\b/.test(source)) continue;
    assert.match(source, /canonical:/, `${relative(page)} metadata is missing a canonical URL`);
  }
});

test('every sitemap route resolves to a page file', () => {
  const consolePages = collectPageFiles(consoleDir).map((file) =>
    path.relative(consoleDir, path.dirname(file)).replace(/\\/g, '/')
  );
  const landingExists = fs.existsSync(path.join(appDir, '(landing)', 'page.tsx'));

  for (const entry of sitemap()) {
    const route = new URL(entry.url).pathname;
    if (route === '/') {
      assert.ok(landingExists, 'sitemap advertises / but the landing page is missing');
      continue;
    }
    if (route.startsWith('/labs/')) {
      const lab = route.slice('/labs/'.length);
      assert.ok(consolePages.includes(`labs/${lab}`), `sitemap advertises ${route} without a page file`);
      continue;
    }
    const segments = route.replace(/^\//, '');
    if (segments.startsWith('workspaces/')) {
      assert.ok(
        fs.existsSync(path.join(consoleDir, 'workspaces', '[workspace]', 'page.tsx')),
        'sitemap advertises a workspace route without a page file'
      );
      continue;
    }
    assert.ok(consolePages.includes(segments), `sitemap advertises ${route} without a page file`);
  }
});
