/**
 * Static console pages.
 *
 * The command palette searches workspaces and capabilities, but those are not
 * the only destinations: Settings, History, Reports, the API reference, and the
 * changelog are plain routes. Listing them here makes them reachable from the
 * palette and gives the drift test something to compare the route tree against.
 */

import { securityLabs } from '@/lib/labs';

export interface AppPage {
  href: string;
  name: string;
  description: string;
  /** Extra search terms that are not in the name or description. */
  keywords: string[];
}

/**
 * Lab pages are generated from the lab registry rather than hand-listed, so a
 * new lab is searchable the moment it is registered.
 */
const labPages: AppPage[] = securityLabs.map((lab) => ({
  href: `/labs/${lab.id}`,
  name: lab.name,
  description: lab.description,
  keywords: [...lab.topics, lab.difficulty, 'lab', 'practice'],
}));

export const appPages: AppPage[] = [
  {
    href: '/dashboard',
    name: 'Dashboard',
    description: 'Start a workflow, jump to a workspace, or search every capability.',
    keywords: ['home', 'start', 'overview'],
  },
  {
    href: '/audit',
    name: 'Website Audit',
    description: 'Run the combined header, TLS, cookie, CORS, robots.txt, and security.txt audit.',
    keywords: ['audit', 'tls', 'headers', 'csp', 'hsts', 'security'],
  },
  {
    href: '/workspaces',
    name: 'Workspaces',
    description: 'Browse every security workflow and its capabilities.',
    keywords: ['workflows', 'tools', 'catalog', 'index'],
  },
  {
    href: '/watchlist',
    name: 'Watchlist',
    description: 'Track targets over time and re-audit them on a schedule.',
    keywords: ['watch', 'monitor', 'baseline', 'schedule', 'regression', 'alerts'],
  },
  {
    href: '/labs',
    name: 'Security Labs',
    description: 'Practice isolated vulnerability scenarios with simulated targets.',
    keywords: ['practice', 'training', 'learning', 'sqli', 'xss'],
  },
  {
    href: '/favorites',
    name: 'Favorites',
    description: 'Starred capability panels, kept locally in this browser.',
    keywords: ['starred', 'pinned', 'saved'],
  },
  {
    href: '/reports',
    name: 'Saved Reports',
    description: 'Review saved reports and export them as Markdown, JSON, or PDF.',
    keywords: ['export', 'pdf', 'markdown', 'json', 'findings'],
  },
  {
    href: '/history',
    name: 'Scan History',
    description: 'Review capability runs recorded in this browser and reopen any panel.',
    keywords: ['runs', 'log', 'recent', 'past'],
  },
  {
    href: '/docs',
    name: 'API Reference',
    description: 'Every JSON endpoint, its request body, rate limits, and provider configuration.',
    keywords: ['api', 'endpoints', 'rest', 'json', 'documentation'],
  },
  {
    href: '/changelog',
    name: 'Changelog',
    description: 'What changed in each CyberKit release.',
    keywords: ['releases', 'versions', 'notes', 'history'],
  },
  {
    href: '/settings',
    name: 'Settings',
    description: 'Manage local data, exports, imports, and optional Cloud Sync backup.',
    keywords: ['backup', 'import', 'export', 'sync', 'privacy', 'delete'],
  },
  {
    href: '/about',
    name: 'About',
    description: 'What CyberKit bundles and how the local-first design works.',
    keywords: ['info', 'stack', 'credits', 'privacy'],
  },
  ...labPages,
];

/** Empty query keeps the palette's default ordering, so nothing is returned. */
export function searchAppPages(query: string): AppPage[] {
  const normalized = query.trim().toLowerCase();
  if (!normalized) return [];
  return appPages.filter((page) =>
    [page.name, page.description, page.keywords.join(' '), page.href]
      .join(' ')
      .toLowerCase()
      .includes(normalized)
  );
}
