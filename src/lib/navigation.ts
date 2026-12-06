import { securityLabs } from './labs';
import { getWorkspaceById } from './tools/workspaces';

export interface NavigationItem {
  href: string;
  label: string;
  icon:
    | 'home'
    | 'grid'
    | 'shield'
    | 'radar'
    | 'file'
    | 'scanner'
    | 'cve'
    | 'labs'
    | 'report'
    | 'history'
    | 'settings'
    | 'star'
    | 'docs'
    | 'changelog';
}

export const primaryNavigation: NavigationItem[] = [
  { href: '/dashboard', label: 'Dashboard', icon: 'home' },
  { href: '/audit', label: 'Website Audit', icon: 'shield' },
  { href: '/workspaces', label: 'Workspaces', icon: 'grid' },
];

export const secondaryNavigation: NavigationItem[] = [
  { href: '/watchlist', label: 'Watchlist', icon: 'radar' },
  { href: '/workspaces/file-triage-ioc', label: 'File Triage', icon: 'file' },
  { href: '/workspaces/domain-ip-intelligence', label: 'Domain / IP', icon: 'radar' },
  { href: '/workspaces/secret-scanner', label: 'Secret Scanner', icon: 'scanner' },
  { href: '/workspaces/cve-kev-intelligence', label: 'CVE / KEV', icon: 'cve' },
  { href: '/labs', label: 'Security Labs', icon: 'labs' },
  { href: '/favorites', label: 'Favorites', icon: 'star' },
  { href: '/reports', label: 'Reports', icon: 'report' },
  { href: '/history', label: 'History', icon: 'history' },
  { href: '/docs', label: 'API Reference', icon: 'docs' },
  { href: '/changelog', label: 'Changelog', icon: 'changelog' },
  { href: '/settings', label: 'Settings', icon: 'settings' },
];

const shortWorkspaceNames: Record<string, string | undefined> = {
  'website-security-audit': 'Website Audit',
  'network-workbench': 'Network',
  'data-transformation': 'Transformations',
  'ctf-decoder-workbench': 'CTF Decoder',
  'hash-crypto-workbench': 'Hash & Crypto',
};

export function pageContext(pathname: string) {
  if (pathname === '/dashboard' || pathname === '/') return { section: 'Console', page: 'Dashboard' };
  if (pathname === '/workspaces') return { section: 'Console', page: 'Workspaces' };
  if (pathname.startsWith('/workspaces/')) {
    const workspace = getWorkspaceById(pathname.split('/')[2]);
    return {
      section: 'Workspace',
      page: workspace?.name ?? 'Workspace',
      short: secondaryNavigation.find((item) => item.href === pathname)?.label ?? shortWorkspaceNames[workspace?.id ?? ''],
    };
  }
  if (pathname.startsWith('/labs/')) return { section: 'Security Labs', page: securityLabs.find((lab) => lab.id === pathname.split('/')[2])?.name ?? 'Security Labs' };
  if (pathname === '/labs') return { section: 'Console', page: 'Security Labs' };
  if (pathname === '/audit') return { section: 'Console', page: 'Website Audit' };
  if (pathname === '/watchlist') return { section: 'Console', page: 'Watchlist' };
  if (pathname === '/favorites') return { section: 'Library', page: 'Favorites' };
  if (pathname === '/reports') return { section: 'Library', page: 'Reports' };
  if (pathname === '/history') return { section: 'Library', page: 'History' };
  if (pathname === '/docs') return { section: 'Reference', page: 'HTTP API' };
  if (pathname === '/changelog') return { section: 'Reference', page: 'Changelog' };
  if (pathname === '/settings') return { section: 'System', page: 'Settings' };
  if (pathname === '/about') return { section: 'System', page: 'About CyberKit' };
  return { section: 'CyberKit', page: 'Security console' };
}
