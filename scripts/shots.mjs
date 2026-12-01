import { chromium } from 'playwright';
import fs from 'node:fs';

import { deepAuditPayload } from '../tests/fixtures/deep-audit-payload.ts';

const BASE = process.env.BASE_URL || 'http://127.0.0.1:3210';
const OUT = 'screens';
const shots = [
  ['dashboard', '/dashboard', 1280],
  ['workspaces', '/workspaces', 1280],
  ['audit', '/audit', 1280],
  ['workspace', '/workspaces/domain-ip-intelligence', 1280],
  ['landing', '/', 1280],
  ['docs', '/docs', 1280],
  ['dashboard-mobile', '/dashboard', 390],
];

// Stateful views need data, so they run against an intercepted API response.
const deepShots = [
  ['audit-deep-desktop', 1280],
  ['audit-deep-mobile', 390],
];

fs.mkdirSync(OUT, { recursive: true });

const browser = await chromium.launch();
for (const [name, path, width] of shots) {
  const page = await browser.newPage({ viewport: { width, height: width > 500 ? 900 : 844 } });
  const errors = [];
  page.on('console', (m) => m.type() === 'error' && errors.push(m.text()));
  await page.goto(BASE + path, { waitUntil: 'load' });
  await page.waitForTimeout(2200);
  await page.screenshot({ path: `${OUT}/${name}.png`, fullPage: false });
  console.log(name, errors.length ? 'ERRORS: ' + errors.slice(0, 3).join(' | ') : 'clean');
  await page.close();
}

for (const [name, width] of deepShots) {
  const page = await browser.newPage({ viewport: { width, height: width > 500 ? 2000 : 3200 } });
  const errors = [];
  page.on('console', (m) => m.type() === 'error' && errors.push(m.text()));
  await page.route('**/api/audit', (route) =>
    route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify(deepAuditPayload) })
  );
  await page.goto(BASE + '/audit', { waitUntil: 'load' });
  await page.fill('input[aria-label="Target website URL to audit"]', 'example.com');
  await page.click('button:has-text("Start Security Audit")');
  await page.waitForSelector('text=Optional standards files');
  const overflow = await page.evaluate(
    () => document.documentElement.scrollWidth - document.documentElement.clientWidth
  );
  await page.screenshot({ path: `${OUT}/${name}.png`, fullPage: true });
  console.log(
    name,
    errors.length ? 'ERRORS: ' + errors.slice(0, 3).join(' | ') : 'clean',
    overflow > 0 ? `HORIZONTAL OVERFLOW ${overflow}px` : ''
  );
  await page.close();
}

await browser.close();
