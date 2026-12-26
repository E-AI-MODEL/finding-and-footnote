import { formatMoment } from "./sil.format";

const HOUR = 3_600_000;

/** When this was read, and a warning when that is more than a day ago: records change, and a kept result does not change along. */
export function readAge(at: string, now: number): { read: string; old: string | null } {
  const hours = Math.floor((now - new Date(at).getTime()) / HOUR);
  const days = Math.floor(hours / 24);
  return {
    read: `Read from the sources on ${formatMoment(at) ?? at}`,
    old: Number.isFinite(hours) && hours >= 24 ? `This was read ${days === 1 ? "a day" : `${days} days`} ago. Records can have changed since. Check again before you act on it.` : null,
  };
}
