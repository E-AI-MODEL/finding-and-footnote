import { useReady } from "@/lib/sil.ready";
import { storageOff } from "@/lib/engine/store";

/** Says so when this browser keeps nothing. A check still works. */
export function StorageNote() {
  const ready = useReady();
  if (!ready || !storageOff()) return null;
  return <p role="status" className="mb-4 rounded-lg border bg-card p-3.5 text-sm leading-relaxed">Your browser blocks storage for this site. You can still run a check, but its result is gone when you close or reload the page. Export it to keep it.</p>;
}
