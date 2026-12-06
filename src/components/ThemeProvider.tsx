'use client';

import { useEffect } from 'react';

export type ThemePreference = 'dark' | 'light' | 'system';

export const THEME_STORAGE_KEY = 'cyberkit-theme:v1';

const themeListeners = new Set<() => void>();

function notifyThemeListeners() {
  for (const listener of themeListeners) {
    listener();
  }
}

export function subscribeThemePreference(listener: () => void): () => void {
  themeListeners.add(listener);
  if (typeof window === 'undefined') {
    return () => {
      themeListeners.delete(listener);
    };
  }
  const onStorage = (event: StorageEvent) => {
    if (event.key === THEME_STORAGE_KEY) listener();
  };
  window.addEventListener('storage', onStorage);
  return () => {
    themeListeners.delete(listener);
    window.removeEventListener('storage', onStorage);
  };
}

export function getServerThemePreferenceSnapshot(): ThemePreference {
  return 'dark';
}

export function readThemePreference(): ThemePreference {
  if (typeof window === 'undefined') return 'dark';
  try {
    const raw = localStorage.getItem(THEME_STORAGE_KEY);
    if (raw === 'light' || raw === 'dark' || raw === 'system') return raw;
  } catch {
    // Storage unavailable.
  }
  return 'dark';
}

export function applyThemePreference(preference: ThemePreference): void {
  if (typeof window === 'undefined') return;
  const resolved =
    preference === 'system'
      ? window.matchMedia('(prefers-color-scheme: light)').matches
        ? 'light'
        : 'dark'
      : preference;
  document.documentElement.dataset.theme = resolved;
}

export function saveThemePreference(preference: ThemePreference): void {
  if (typeof window === 'undefined') return;
  try {
    localStorage.setItem(THEME_STORAGE_KEY, preference);
  } catch {
    // Storage unavailable.
  }
  applyThemePreference(preference);
  notifyThemeListeners();
}

/** Applies the persisted Dark / Light / System preference on the client without hydration drift. */
export default function ThemeProvider() {
  useEffect(() => {
    const pref = readThemePreference();
    applyThemePreference(pref);

    const media = window.matchMedia('(prefers-color-scheme: light)');
    const onMediaChange = () => {
      if (readThemePreference() === 'system') {
        applyThemePreference('system');
      }
    };
    const onStorage = (event: StorageEvent) => {
      if (event.key === THEME_STORAGE_KEY) {
        applyThemePreference(readThemePreference());
      }
    };
    media.addEventListener('change', onMediaChange);
    window.addEventListener('storage', onStorage);
    return () => {
      media.removeEventListener('change', onMediaChange);
      window.removeEventListener('storage', onStorage);
    };
  }, []);

  return null;
}
