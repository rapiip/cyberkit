import { listTransformOperations, type TransformOperationId, type TransformStep } from '@/lib/tools/transforms/engine';

const VALID_OPERATION_IDS = new Set<string>(listTransformOperations().map((op) => op.id));

/**
 * Saved transformation-pipeline recipes.
 *
 * Recipes live in `localStorage`, which is an external store, so they are read
 * through `useSyncExternalStore` rather than a `useState` initializer. Reading
 * storage during the first client render would produce different markup than
 * the prerendered HTML and React would throw the hydration away.
 *
 * The snapshot is cached per workspace: `getSnapshot` must return the same
 * reference until the underlying data actually changes.
 */

export interface SavedRecipe {
  id: string;
  name: string;
  steps: TransformStep[];
}

const STORAGE_PREFIX = 'cyberkit:pipeline-recipes:';

const EMPTY_RECIPES: SavedRecipe[] = [];
const snapshotCache = new Map<string, SavedRecipe[]>();
const listeners = new Set<() => void>();

function storageKey(workspaceId: string) {
  return `${STORAGE_PREFIX}${workspaceId}`;
}

function emit() {
  for (const listener of listeners) listener();
}

/**
 * Recipes come from a store the user can hand-edit or truncate, so every field
 * is validated. One bad entry must not break the whole panel.
 */
export function parseRecipes(raw: string | null): SavedRecipe[] {
  if (!raw) return [];
  try {
    const parsed: unknown = JSON.parse(raw);
    if (!Array.isArray(parsed)) return [];
    return parsed.flatMap((entry) => {
      if (typeof entry !== 'object' || entry === null) return [];
      const candidate = entry as Partial<SavedRecipe>;
      if (typeof candidate.id !== 'string' || typeof candidate.name !== 'string') return [];
      if (!Array.isArray(candidate.steps)) return [];
      const steps = candidate.steps.flatMap((step, index) => {
        if (typeof step !== 'object' || step === null) return [];
        const value = step as Partial<TransformStep>;
        if (typeof value.operationId !== 'string' || !VALID_OPERATION_IDS.has(value.operationId)) return [];
        return [{
          id: typeof value.id === 'string' && value.id ? value.id : `restored-step-${index}`,
          operationId: value.operationId as TransformOperationId,
          enabled: value.enabled !== false,
          options: typeof value.options === 'object' && value.options !== null ? value.options : {},
        } as TransformStep];
      });
      return [{ id: candidate.id, name: candidate.name, steps }];
    });
  } catch {
    return [];
  }
}

function readFromStorage(workspaceId: string): SavedRecipe[] {
  if (typeof window === 'undefined') return EMPTY_RECIPES;
  const key = storageKey(workspaceId);
  let stored: string | null;
  try {
    stored = localStorage.getItem(key);
  } catch {
    return EMPTY_RECIPES;
  }
  if (!stored) return EMPTY_RECIPES;
  const parsed = parseRecipes(stored);
  if (!parsed.length) {
    try {
      localStorage.removeItem(key);
    } catch {
      // Storage may be unavailable; the in-memory list stays authoritative.
    }
    return EMPTY_RECIPES;
  }
  return parsed;
}

export function subscribePipelineRecipes(listener: () => void) {
  listeners.add(listener);
  return () => {
    listeners.delete(listener);
  };
}

export function getPipelineRecipesSnapshot(workspaceId: string): SavedRecipe[] {
  const key = storageKey(workspaceId);
  const cached = snapshotCache.get(key);
  if (cached) return cached;
  const parsed = readFromStorage(workspaceId);
  snapshotCache.set(key, parsed);
  return parsed;
}

/** During hydration the prerendered HTML has no recipes, so match it exactly. */
export function getServerPipelineRecipesSnapshot(): SavedRecipe[] {
  return EMPTY_RECIPES;
}

export function writePipelineRecipes(
  workspaceId: string,
  recipes: SavedRecipe[],
): { persisted: boolean; message?: string } {
  const key = storageKey(workspaceId);
  snapshotCache.set(key, recipes);
  let persisted = true;
  let message: string | undefined;
  try {
    localStorage.setItem(key, JSON.stringify(recipes));
  } catch (error) {
    persisted = false;
    message = error instanceof Error ? error.message : undefined;
  }
  emit();
  return { persisted, message };
}

/** Keeps other tabs in sync; the cache is dropped so the next read is fresh. */
export function invalidatePipelineRecipes(workspaceId?: string) {
  if (workspaceId) {
    snapshotCache.delete(storageKey(workspaceId));
  } else {
    snapshotCache.clear();
  }
  emit();
}
