/**
 * Release notes.
 *
 * Kept as data rather than prose so the changelog page and any future release
 * tooling read from one source. Newest entry first.
 */

export type ChangeKind = 'added' | 'changed' | 'fixed' | 'removed';

export interface ChangelogEntry {
  version: string;
  date: string;
  summary: string;
  changes: Array<{ kind: ChangeKind; text: string }>;
}

export const changelog: ChangelogEntry[] = [
  {
    version: '0.2.0',
    date: '2026-11-16',
    summary: 'Accessibility, metadata, and hydration hardening across the console.',
    changes: [
      {
        kind: 'fixed',
        text: 'Saved pipeline recipes and the Cloud Sync timestamp no longer break hydration: both read localStorage through an external store instead of a render-time initializer.',
      },
      {
        kind: 'fixed',
        text: 'The Run button stays enabled while a panel form is incomplete, so the missing field is discoverable by clicking instead of guessing why the button is dead.',
      },
      {
        kind: 'fixed',
        text: 'Leaving a workspace panel now aborts the in-flight request and clears the copy-to-clipboard timer.',
      },
      {
        kind: 'fixed',
        text: 'Lab difficulty badges reflect the real difficulty instead of always rendering amber.',
      },
      {
        kind: 'added',
        text: 'Every console route exports its own title, description, and canonical URL; the sitemap derives lab routes from the lab registry.',
      },
      {
        kind: 'added',
        text: 'API reference and this changelog, both generated from data modules that drift tests guard.',
      },
      {
        kind: 'changed',
        text: 'Catalogue figures on the landing page and About page are derived from the tool, workspace, and lab registries.',
      },
    ],
  },
  {
    version: '0.1.0',
    date: '2026-10-20',
    summary: 'First complete release: workflows, workspaces, labs, and reports.',
    changes: [
      {
        kind: 'added',
        text: 'Eleven security workspaces covering website audit, domain and IP intelligence, file triage, secret scanning, CVE and KEV lookup, network math, data transformation, and CTF decoding.',
      },
      {
        kind: 'added',
        text: 'Seven teaching labs: SQL injection, XSS, stored XSS, DOM XSS, CSRF, IDOR, and authentication bypass, each with a simulated target and mitigation walkthrough.',
      },
      {
        kind: 'added',
        text: 'Cross-tool report assembly with Markdown, JSON, and PDF export, plus a searchable scan history and saved-report library.',
      },
      {
        kind: 'added',
        text: 'Command palette with value commands, workspace favourites, and a keyboard-navigable mobile sidebar.',
      },
      {
        kind: 'added',
        text: 'Optional Cloud Sync: a client-encrypted backup envelope stored through a write-key-protected endpoint.',
      },
    ],
  },
];

export const changeKindLabel: Record<ChangeKind, string> = {
  added: 'Added',
  changed: 'Changed',
  fixed: 'Fixed',
  removed: 'Removed',
};

/** Badge class per change kind; only the tokens that exist in globals.css. */
export const changeKindBadge: Record<ChangeKind, string> = {
  added: 'badge-green',
  changed: 'badge-cyan',
  fixed: 'badge-amber',
  removed: 'badge-red',
};
