// Which research runs are really at work, in any tab of this browser. A page that runs one holds a lock with its number. The browser lets
// go of it when that page closes or reloads, so a run that was cut off is known at once.
const PREFIX = "sil-run:";
const holding = new Map<string, () => void>();

/** Holds the lock of a run until letRunGo. `still` tells whether the run is still wanted by the time the browser gives the lock. */
export function holdRun(id: string, still: () => boolean): void {
  try {
    void navigator.locks.request(PREFIX + id, () => (still() ? new Promise<void>((resolve) => { holding.set(id, resolve); }) : undefined)).catch(() => undefined);
  } catch {
    // Without locks a run that was cut off is known after a while instead of at once.
  }
}

export function letRunGo(id: string): void {
  holding.get(id)?.();
  holding.delete(id);
}

/** The runs that a page is working on now, or null when this browser cannot tell. */
export async function runsInTabs(): Promise<ReadonlySet<string> | null> {
  try {
    const { held } = await navigator.locks.query();
    return new Set((held ?? []).flatMap(({ name }) => (name?.startsWith(PREFIX) ? [name.slice(PREFIX.length)] : [])));
  } catch {
    return null;
  }
}
