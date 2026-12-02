import { useSyncExternalStore } from "react";
import { PROFILES, type ProfileId } from "./plugins";

/** Per-profile plugin overrides, persisted until SQLite takes over in phase 3. */
type Overrides = Record<ProfileId, Record<string, boolean>>;

const KEY = "forensic-studio.profiles.v1";
const EMPTY: Overrides = { quick: {}, malware: {}, network: {}, full: {} };

let state: Overrides = load();
const listeners = new Set<() => void>();

function load(): Overrides {
  try {
    const raw = localStorage.getItem(KEY);
    if (!raw) return EMPTY;
    const parsed = JSON.parse(raw) as Partial<Overrides>;
    return { ...EMPTY, ...parsed };
  } catch {
    return EMPTY;
  }
}

function emit() {
  localStorage.setItem(KEY, JSON.stringify(state));
  for (const l of listeners) l();
}

export function pluginsFor(profile: ProfileId, overrides: Overrides = state): string[] {
  const base = PROFILES.find((p) => p.id === profile)?.plugins ?? [];
  const ov = overrides[profile] ?? {};
  const set = new Set(base);
  for (const [id, on] of Object.entries(ov)) {
    if (on) set.add(id);
    else set.delete(id);
  }
  return [...set];
}

export function isEnabled(profile: ProfileId, pluginId: string, overrides: Overrides = state): boolean {
  const ov = overrides[profile] ?? {};
  if (pluginId in ov) return ov[pluginId];
  return (PROFILES.find((p) => p.id === profile)?.plugins ?? []).includes(pluginId);
}

export function togglePlugin(profile: ProfileId, pluginId: string) {
  const on = isEnabled(profile, pluginId);
  state = { ...state, [profile]: { ...(state[profile] ?? {}), [pluginId]: !on } };
  emit();
}

export function useProfileOverrides(): Overrides {
  return useSyncExternalStore(
    (cb) => {
      listeners.add(cb);
      return () => listeners.delete(cb);
    },
    () => state,
    () => state,
  );
}
