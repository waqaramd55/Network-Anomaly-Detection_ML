import { useSyncExternalStore } from "react";

export type Theme = "light" | "dark";
const KEY = "flowsentinel-theme";
const listeners = new Set<() => void>();

const current = (): Theme => (document.documentElement.dataset.theme === "dark" ? "dark" : "light");

export function setTheme(t: Theme) {
  document.documentElement.dataset.theme = t;
  try {
    localStorage.setItem(KEY, t);
  } catch {
    /* private browsing: the choice lasts until the page closes */
  }
  listeners.forEach((l) => l());
}

export function initTheme() {
  let saved: string | null = null;
  try {
    saved = localStorage.getItem(KEY);
  } catch {
    /* storage blocked */
  }
  document.documentElement.dataset.theme = saved === "dark" ? "dark" : "light";
}

export const useTheme = () =>
  useSyncExternalStore((l) => (listeners.add(l), () => void listeners.delete(l)), current);
