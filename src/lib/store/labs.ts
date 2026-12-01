import { create } from 'zustand';

const STORAGE_KEY = 'cyberkit-lab-progress:v1';

function readCompleted(): string[] {
  if (typeof window === 'undefined') return [];
  try {
    const stored = localStorage.getItem(STORAGE_KEY);
    if (!stored) return [];
    const parsed: unknown = JSON.parse(stored);
    if (!Array.isArray(parsed)) return [];
    return parsed.filter((value): value is string => typeof value === 'string');
  } catch {
    // Corrupt or unreadable progress is treated as "nothing completed yet".
    return [];
  }
}

function writeCompleted(completed: string[]) {
  if (typeof window === 'undefined') return;
  try {
    localStorage.setItem(STORAGE_KEY, JSON.stringify(completed));
  } catch {
    // Storage unavailable or over quota; progress stays in memory.
  }
}

interface LabProgressStore {
  completed: string[];
  markComplete: (labId: string) => void;
  isComplete: (labId: string) => boolean;
  resetProgress: () => void;
  loadFromStorage: () => void;
}

/**
 * Tracks which teaching labs the analyst has solved. Progress is local-only:
 * it never leaves the browser and is excluded from reports and Cloud Sync.
 */
export const useLabProgressStore = create<LabProgressStore>((set, get) => ({
  completed: [],
  markComplete: (labId) => {
    const current = get().completed;
    if (current.includes(labId)) return;
    const completed = [...current, labId];
    set({ completed });
    writeCompleted(completed);
  },
  isComplete: (labId) => get().completed.includes(labId),
  resetProgress: () => {
    set({ completed: [] });
    if (typeof window === 'undefined') return;
    try {
      localStorage.removeItem(STORAGE_KEY);
    } catch {
      // Nothing to clean up when storage is unreachable.
    }
  },
  loadFromStorage: () => {
    set({ completed: readCompleted() });
  },
}));
