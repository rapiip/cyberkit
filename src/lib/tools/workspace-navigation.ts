import { isPersistenceRestrictedTool } from '@/lib/security/privacy';
import { allToolMetadata, type ToolMetadata } from './metadata';
import {
  getWorkspaceById,
  getWorkspaceForTool,
  workspaceRegistry,
  type WorkspaceDefinition,
  type WorkspaceId,
} from './workspaces';

export interface NavigationResult {
  id: string;
  name: string;
  description: string;
  href: string;
  maturity: WorkspaceDefinition['maturity'];
  kind: 'workspace' | 'tool';
  workspaceName: string;
}

export const priorityWorkspaces = workspaceRegistry.filter((workspace) => workspace.priority);

export function getWorkspaceTools(workspaceId: WorkspaceId): ToolMetadata[] {
  const workspace = getWorkspaceById(workspaceId);
  if (!workspace) return [];
  return workspace.toolIds
    .map((toolId) => allToolMetadata.find((tool) => tool.id === toolId))
    .filter((tool): tool is ToolMetadata => tool !== undefined);
}

export function getWorkspaceToolHref(tool: Pick<ToolMetadata, 'id'>): string {
  const workspace = getWorkspaceForTool(tool.id);
  return workspace ? `${workspace.canonicalPath}?tool=${encodeURIComponent(tool.id)}` : '/workspaces';
}

export function searchWorkspaceNavigation(query: string): NavigationResult[] {
  const normalized = query.trim().toLowerCase();
  const workspaceResults = workspaceRegistry
    .filter((workspace) => {
      if (!normalized) return true;
      return [workspace.name, workspace.description, workspace.goal, workspace.maturity]
        .join(' ')
        .toLowerCase()
        .includes(normalized);
    })
    .map((workspace) => ({
      id: workspace.id,
      name: workspace.name,
      description: workspace.description,
      href: workspace.canonicalPath,
      maturity: workspace.maturity,
      kind: 'workspace' as const,
      workspaceName: workspace.name,
    }));

  if (!normalized) return workspaceResults;

  const toolResults = allToolMetadata
    .filter((tool) =>
      [tool.name, tool.shortDescription, tool.description, tool.tags.join(' ')]
        .join(' ')
        .toLowerCase()
        .includes(normalized)
    )
    .map((tool) => {
      const workspace = getWorkspaceForTool(tool.id);
      return {
        id: tool.id,
        name: tool.name,
        description: tool.shortDescription,
        href: getWorkspaceToolHref(tool),
        maturity: workspace?.maturity ?? tool.maturity,
        kind: 'tool' as const,
        workspaceName: workspace?.name ?? 'Workspace',
      };
    });

  return [...workspaceResults, ...toolResults];
}

export interface ValueCommand {
  tool: ToolMetadata;
  value: string;
  href: string;
}

/** Input ids a value command can target, in priority order. Sensitive secret/token tools are excluded. */
const VALUE_INPUT_IDS = ['url', 'hostname', 'ipOrDomain', 'indicator', 'query', 'cidr', 'ip', 'email', 'hash'];

/** Normalises a display name into a comparable token. */
function tokenize(value: string) {
  return value
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '');
}

/**
 * Parses palette "value commands" of the shape `whois example.com` into a deep
 * link that opens the matching panel with the value already in its primary
 * input.
 *
 * Matching runs in tiers (exact id/slug, exact name, id/slug prefix, tag). A
 * tier that matches more than one capability is treated as ambiguous and
 * returns null, so the palette never guesses which tool the analyst meant.
 */
export function parseValueCommand(query: string): ValueCommand | null {
  const trimmed = query.trim();
  const match = trimmed.match(/^(\S+)\s+(.+)$/);
  if (!match) return null;

  const [, rawToken, rawValue] = match;
  const token = tokenize(rawToken.replace(/^\/+/, ''));
  const value = rawValue.trim();
  if (!token || !value) return null;

  const tiers: Array<(tool: ToolMetadata) => boolean> = [
    (tool) => tool.id.toLowerCase() === token || tool.slug.toLowerCase() === token,
    (tool) => tokenize(tool.name) === token,
    (tool) => tool.id.toLowerCase().startsWith(token) || tool.slug.toLowerCase().startsWith(token),
    (tool) => tool.tags.some((tag) => tag.toLowerCase() === token),
  ];

  let tool: ToolMetadata | undefined;
  for (const matchesTier of tiers) {
    const matches = allToolMetadata.filter(matchesTier);
    if (matches.length === 0) continue;
    if (matches.length > 1) return null;
    tool = matches[0];
    break;
  }
  if (!tool) return null;
  if (isPersistenceRestrictedTool(tool.id)) return null;

  const workspace = getWorkspaceForTool(tool.id);
  if (!workspace) return null;
  const hasValueInput = tool.inputs.some((input) => VALUE_INPUT_IDS.includes(input.id));
  if (!hasValueInput) return null;

  return {
    tool,
    value,
    href: `${workspace.canonicalPath}?tool=${encodeURIComponent(tool.id)}&value=${encodeURIComponent(value)}`,
  };
}

export function nextSelectionIndex(
  currentIndex: number,
  direction: 'next' | 'previous',
  resultCount: number
): number {
  if (resultCount <= 0) return 0;
  if (direction === 'next') return Math.min(currentIndex + 1, resultCount - 1);
  return Math.max(currentIndex - 1, 0);
}
