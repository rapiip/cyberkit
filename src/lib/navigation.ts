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
