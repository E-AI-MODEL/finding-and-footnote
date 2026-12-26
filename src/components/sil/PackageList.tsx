import { useId, type ChangeEvent } from "react";
import { toast } from "sonner";

import { MAX_FILE, readPackages } from "@/lib/sil.packages";
import { remember, useRemembered } from "@/lib/sil.remember";

async function open(event: ChangeEvent<HTMLInputElement>) {
  const input = event.currentTarget;
  const chosen = input.files?.[0];
  if (!chosen) return;
  const read = chosen.size > MAX_FILE ? null : readPackages(await chosen.text(), chosen.name);
  input.value = "";
  if (!read) {
    toast.error("No packages could be read from this file. Try package-lock.json, requirements.txt or an SBOM in JSON.");
    return;
  }
  const kept = remember({ packages: { file: chosen.name.slice(0, 200), list: read.list } });
  const some = read.total > read.list.length ? ` The file has ${read.total}; only the first ${read.list.length} are used.` : "";
  toast.success(`${read.list.length} ${read.list.length === 1 ? "package" : "packages"} on your list.${some}${kept ? "" : " This browser does not store them, so they are gone when you close the page."}`);
}

/** Opens a list of packages on this device. The file itself is not kept. */
export function PackageList({ ready }: { ready: boolean }) {
  const id = useId();
  const { file, list } = useRemembered().packages;
  return (
    <div className="mt-4 border-t pt-4">
      <p className="font-semibold">Your packages</p>
      <p className="mt-0.5 text-sm leading-relaxed text-muted-foreground">{list.length > 0 ? `${list.length} from ${file}.` : "Open package-lock.json, requirements.txt, an SBOM or another list. It is read on your device and not sent."}</p>
      <div className="mt-2 flex flex-wrap items-center gap-x-4 gap-y-1">
        <label htmlFor={id} className="inline-flex min-h-11 cursor-pointer items-center rounded-lg action px-4 text-sm font-medium focus-within:outline-2 focus-within:outline-offset-2 focus-within:outline-ring">
          {list.length > 0 ? "Choose another file" : "Choose a file"}
          <input id={id} type="file" disabled={!ready} onChange={(event) => void open(event).catch(() => toast.error("This file could not be read."))} className="sr-only" />
        </label>
        {list.length > 0 && <button type="button" onClick={() => remember({ packages: { file: "", list: [] } })} className="inline-flex min-h-11 cursor-pointer items-center text-sm font-medium underline underline-offset-4">Remove</button>}
      </div>
    </div>
  );
}
