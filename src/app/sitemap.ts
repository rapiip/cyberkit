import type { MetadataRoute } from 'next';
import { workspaceRegistry } from '@/lib/tools/workspaces';
import { securityLabs } from '@/lib/labs';

const staticRoutes: Array<{
  route: string;
  changeFrequency: 'daily' | 'weekly' | 'monthly' | 'yearly';
  priority: number;
}> = [
  { route: '', changeFrequency: 'weekly', priority: 1 },
  { route: '/dashboard', changeFrequency: 'weekly', priority: 0.9 },
  { route: '/workspaces', changeFrequency: 'weekly', priority: 0.95 },
  { route: '/audit', changeFrequency: 'weekly', priority: 0.9 },
  { route: '/watchlist', changeFrequency: 'weekly', priority: 0.7 },
  { route: '/labs', changeFrequency: 'monthly', priority: 0.8 },
  { route: '/about', changeFrequency: 'yearly', priority: 0.5 },
  { route: '/history', changeFrequency: 'yearly', priority: 0.3 },
  { route: '/favorites', changeFrequency: 'yearly', priority: 0.3 },
  { route: '/reports', changeFrequency: 'yearly', priority: 0.3 },
  { route: '/docs', changeFrequency: 'monthly', priority: 0.6 },
  { route: '/changelog', changeFrequency: 'monthly', priority: 0.4 },
  { route: '/settings', changeFrequency: 'yearly', priority: 0.3 },
];

export default function sitemap(): MetadataRoute.Sitemap {
  const baseUrl = process.env.NEXT_PUBLIC_APP_URL || 'http://localhost:3000';
  const now = new Date();

  return [
    ...staticRoutes.map(({ route, changeFrequency, priority }) => ({
      url: `${baseUrl}${route}`,
      lastModified: now,
      changeFrequency,
      priority,
    })),
    ...workspaceRegistry.map((workspace) => ({
      url: `${baseUrl}${workspace.canonicalPath}`,
      lastModified: now,
      changeFrequency: 'weekly' as const,
      priority: 0.85,
    })),
    // Derived from the registry so a new lab cannot be forgotten here.
    ...securityLabs.map((lab) => ({
      url: `${baseUrl}/labs/${lab.id}`,
      lastModified: now,
      changeFrequency: 'monthly' as const,
      priority: 0.7,
    })),
  ];
}
