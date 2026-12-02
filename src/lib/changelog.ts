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
    version: '0.3.2',
    date: '2026-12-02',
    summary: 'History filtering and stricter validation for network and utility inputs.',
    changes: [
      {
        kind: 'added',
        text: 'Scan History now searches tool names, inputs, and summaries, with status filtering and a clear-filter empty state.',
      },
      {
        kind: 'fixed',
        text: 'CIDR parsing rejects extra slash segments and accepts valid IPv4-mapped IPv6 addresses; Caesar shifts normalize negative offsets and Unicode decoding rejects malformed or invalid code points.',
      },
      {
        kind: 'fixed',
        text: 'CSP generation rejects directive injection and malformed source expressions, email format checks enforce local and domain label rules, regex match caps retain at most 300 entries, and imported favorites are bounded and deduplicated.',
      },
    ],
  },
  {
    version: '0.3.1',
    date: '2026-12-02',
    summary: 'Hardening pass across the scanner and API request handling.',
    changes: [
      {
        kind: 'fixed',
        text: 'Every JSON endpoint now caps the request body, rejecting oversized payloads with 413 instead of buffering them; Cloud Sync keeps its larger envelope allowance and still refuses anything past it before storage is touched.',
      },
      {
        kind: 'fixed',
        text: 'Provider fetches keep their abort deadline after response headers arrive, so a stalled body can no longer hold a route handler open.',
      },
      {
        kind: 'fixed',
        text: 'The SSRF filter now blocks the reserved 198.18.0.0/15 range.',
      },
      {
        kind: 'fixed',
        text: 'File and IOC tools receive the workspace cancel signal and progress callbacks, so Cancel aborts the analysis instead of leaving it running.',
      },
      {
        kind: 'fixed',
        text: 'Hex decoding rejects stray characters instead of silently dropping them, the CVE lookup applies its severity filter to direct CVE ID queries, and IPv6 parsing rejects addresses with a redundant or overflowing "::".',
      },
    ],
  },
  {
    version: '0.3.0',
    date: '2026-12-01',
    summary: 'Deep security posture scanning with comparable baselines.',
    changes: [
      {
        kind: 'added',
        text: 'Deep audit reports DNS mail posture (SPF, DMARC, MX, CAA), a TLS certificate matrix (key type and size, signature, SAN, hostname coverage, OCSP stapling), and an external resource origin inventory, all inside the single origin you submit.',
      },
      {
        kind: 'added',
        text: 'Optional standards files (manifest.webmanifest, ads.txt, assetlinks.json, apple-app-site-association) are fetched once each and reported as present, absent, or invalid JSON, with the raw body never leaving the server.',
      },
      {
        kind: 'added',
        text: 'Baseline comparison names the reason it cannot compare: a baseline from another hostname or another scan depth is labelled informational instead of being reported as a regression.',
      },
      {
        kind: 'changed',
        text: 'Snapshot diffs now cover headers, CSP directives, redirect chains, TLS protocol and cipher, external origins, and standards-file status, and the Markdown report carries the same detail.',
      },
      {
        kind: 'changed',
        text: 'One HTML parser feeds both the resource inventory and the HTML findings, so protocol-relative URLs, srcset candidates, and same-origin assets are classified consistently.',
      },
    ],
  },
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
