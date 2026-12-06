import { create } from 'zustand';

export const LAB_PROGRESS_STORAGE_KEY = 'cyberkit-lab-progress:v1';

function readCompleted(): string[] {
  if (typeof window === 'undefined') return [];
  try {
    const stored = localStorage.getItem(LAB_PROGRESS_STORAGE_KEY);
    if (!stored) return [];
    const parsed: unknown = JSON.parse(stored);
    if (!Array.isArray(parsed)) return [];
    return Array.from(new Set(parsed.filter((value): value is string => typeof value === 'string')));
  } catch {
    return [];
  }
}

function writeCompleted(completed: string[]) {
  if (typeof window === 'undefined') return;
  try {
    localStorage.setItem(LAB_PROGRESS_STORAGE_KEY, JSON.stringify(completed));
  } catch {
    // Storage unavailable or over quota; progress stays in memory.
  }
}

interface LabProgressStore {
  completed: string[];
  hydrated: boolean;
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
  hydrated: false,
  markComplete: (labId) => {
    if (!get().hydrated) get().loadFromStorage();
    const current = get().completed;
    if (current.includes(labId)) return;
    const completed = [...current, labId];
    set({ completed, hydrated: true });
    writeCompleted(completed);
  },
  isComplete: (labId) => get().completed.includes(labId),
  resetProgress: () => {
    set({ completed: [], hydrated: true });
    if (typeof window === 'undefined') return;
    try {
      localStorage.removeItem(LAB_PROGRESS_STORAGE_KEY);
    } catch {
      // Nothing to clean up when storage is unreachable.
    }
  },
  loadFromStorage: () => {
    set({ completed: readCompleted(), hydrated: true });
  },
}));
