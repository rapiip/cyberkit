/**
 * Locale-pinned date formatting.
 *
 * `toLocaleString()` with no locale uses the runtime default, which differs
 * between the Node server and the visitor's browser and between visitors. That
 * makes rendered output non-deterministic, so every user-facing timestamp goes
 * through these helpers instead.
 */

const dateTimeFormat = new Intl.DateTimeFormat('en-US', {
  dateStyle: 'medium',
  timeStyle: 'short',
});

const dateFormat = new Intl.DateTimeFormat('en-US', { dateStyle: 'medium' });

function toDate(value: string | number | Date | null | undefined): Date | null {
  if (value === null || value === undefined || value === '') return null;
  const parsed = value instanceof Date ? value : new Date(value);
  return Number.isNaN(parsed.getTime()) ? null : parsed;
}

/** Medium date plus short time, e.g. "Nov 16, 2026, 3:42 PM". */
export function formatDateTime(value: string | number | Date | null | undefined, fallback = '—'): string {
  const date = toDate(value);
  return date ? dateTimeFormat.format(date) : fallback;
}

/** Medium date only, e.g. "Nov 16, 2026". */
export function formatDate(value: string | number | Date | null | undefined, fallback = '—'): string {
  const date = toDate(value);
  return date ? dateFormat.format(date) : fallback;
}
