'use client';

import { useEffect, useMemo } from 'react';
import Link from 'next/link';
import { motion } from 'framer-motion';
import { ArrowRight, Star, Trash2 } from 'lucide-react';
import StatePanel from '@/components/ui/StatePanel';
import { useFavoritesStore } from '@/lib/store';
import { allToolMetadata } from '@/lib/tools/metadata';
import { getWorkspaceForTool } from '@/lib/tools/workspaces';
import { getWorkspaceToolHref } from '@/lib/tools/workspace-navigation';

export default function FavoritesClient() {
  const favorites = useFavoritesStore((state) => state.favorites);
  const toggleFavorite = useFavoritesStore((state) => state.toggleFavorite);
  const loadFromStorage = useFavoritesStore((state) => state.loadFromStorage);

  useEffect(() => {
    loadFromStorage();
  }, [loadFromStorage]);

  /**
   * Favorites are stored as tool ids, so a renamed or retired tool would
   * otherwise render as a dead row. Unresolvable ids are dropped from the list
   * the user sees and reported as stale so the store can be cleaned up.
   */
  const { resolved, stale } = useMemo(() => {
    const resolvedTools: Array<{ tool: (typeof allToolMetadata)[number]; href: string; workspaceName: string }> = [];
    const staleIds: string[] = [];
    for (const id of favorites) {
      const tool = allToolMetadata.find((candidate) => candidate.id === id);
      if (!tool) {
        staleIds.push(id);
        continue;
      }
      resolvedTools.push({
        tool,
        href: getWorkspaceToolHref(tool),
        workspaceName: getWorkspaceForTool(tool.id)?.name ?? 'Workspace',
      });
    }
    return { resolved: resolvedTools, stale: staleIds };
  }, [favorites]);

  return (
    <div className="page-shell-tight space-y-6">
      <div>
        <h1 className="flex items-center gap-2 text-2xl font-bold">
          <Star size={24} className="text-cyber-amber" /> Favorites
        </h1>
        <p className="mt-1 max-w-2xl text-sm text-muted-foreground">
          Starred capability panels are stored in this browser only. Open a panel straight from here, or
          unstar it to keep the list focused.
        </p>
      </div>

      {stale.length > 0 && (
        <div className="glass-card flex flex-wrap items-center justify-between gap-3 border-status-warn/20 p-4 text-xs text-muted-foreground">
          <span>
            {stale.length} saved favorite(s) no longer match a capability panel and are hidden.
          </span>
          <button
            type="button"
            onClick={() => stale.forEach((id) => toggleFavorite(id))}
            className="btn-cyber btn-ghost btn-sm"
          >
            Remove stale entries
          </button>
        </div>
      )}

      {resolved.length === 0 ? (
        <StatePanel
          icon={<Star size={24} />}
          title="No favorites yet"
          description="Open any workspace panel and use the Favorite button in the input card to pin it here."
          action={
            <Link href="/workspaces" className="text-sm text-cyber-cyan hover:text-foreground">
              Browse workspaces
            </Link>
          }
        />
      ) : (
        <div className="space-y-3">
          {resolved.map(({ tool, href, workspaceName }, index) => (
            <motion.article
              key={tool.id}
              initial={{ opacity: 0, y: 10 }}
              animate={{ opacity: 1, y: 0 }}
              transition={{ delay: Math.min(index * 0.04, 0.3) }}
              className="glass-card flex flex-wrap items-start justify-between gap-4 p-5"
            >
              <div className="min-w-0">
                <div className="flex flex-wrap items-center gap-2">
                  <h2 className="text-sm font-semibold">{tool.name}</h2>
                  <span className="badge badge-cyan text-xs">{workspaceName}</span>
                  <span className="badge badge-purple text-xs">{tool.executionType}-side</span>
                </div>
                <p className="mt-2 max-w-2xl text-sm text-muted-foreground">{tool.shortDescription}</p>
                <div className="mt-3 flex flex-wrap gap-1.5">
                  {tool.tags.slice(0, 6).map((tag) => (
                    <span
                      key={tag}
                      className="badge border border-border bg-[color:var(--panel-subtle)] text-xs text-muted-foreground"
                    >
                      {tag}
                    </span>
                  ))}
                </div>
              </div>
              <div className="flex flex-wrap items-center gap-2">
                <Link href={href} className="btn-cyber btn-primary btn-sm">
                  Open panel <ArrowRight size={12} />
                </Link>
                <button
                  type="button"
                  onClick={() => toggleFavorite(tool.id)}
                  className="btn-cyber btn-ghost btn-sm text-muted-foreground hover:text-cyber-red"
                  aria-label={`Remove ${tool.name} from favorites`}
                >
                  <Trash2 size={12} /> Unstar
                </button>
              </div>
            </motion.article>
          ))}
        </div>
      )}
    </div>
  );
}
