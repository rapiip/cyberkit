/**
 * Locale- and timezone-pinned date formatting.
 *
 * `toLocaleString()` with no locale or timezone uses the runtime default, which
 * differs between the Node server and the visitor's browser and can trigger
 * React hydration mismatches. Pinning both `en-US` and `UTC` keeps SSR and
 * client output deterministic.
 */

const dateTimeFormat = new Intl.DateTimeFormat('en-US', {
  dateStyle: 'medium',
  timeStyle: 'short',
  timeZone: 'UTC',
});

const dateFormat = new Intl.DateTimeFormat('en-US', {
  dateStyle: 'medium',
  timeZone: 'UTC',
});

function toDate(value: string | number | Date | null | undefined): Date | null {
  if (value === null || value === undefined || value === '') return null;
  const parsed = value instanceof Date ? value : new Date(value);
  return Number.isNaN(parsed.getTime()) ? null : parsed;
}

/** Medium date plus short UTC time, e.g. "Nov 16, 2026, 3:42 PM UTC". */
export function formatDateTime(value: string | number | Date | null | undefined, fallback = '—'): string {
  const date = toDate(value);
  return date ? `${dateTimeFormat.format(date)} UTC` : fallback;
}

/** Medium UTC date only, e.g. "Nov 16, 2026". */
export function formatDate(value: string | number | Date | null | undefined, fallback = '—'): string {
  const date = toDate(value);
  return date ? dateFormat.format(date) : fallback;
}
