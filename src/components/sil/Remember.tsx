import { useRouterState } from "@tanstack/react-router";
import { Plus } from "lucide-react";
import { useState, type FormEvent } from "react";
import { toast } from "sonner";

import { allowNotifications, notifyState, type NotifyState } from "@/lib/sil.notify";
import { useReady } from "@/lib/sil.ready";
import { EVERY, isOn, QUICK, remember, setSoftware, useRemembered, versionOf, type Remembered } from "@/lib/sil.remember";
import { SquashSwitch } from "./controls";
import { Disclosure } from "./Disclosure";
import { PackageList } from "./PackageList";

const WHY_NOT: Partial<Record<NotifyState, string>> = {
  blocked: "This browser blocks notifications for this site. You can allow them in the settings of the browser.",
  "home-screen": "An iPhone or iPad only allows notifications after you add this site to the Home Screen. Your list there starts empty.",
  none: "This browser can’t show notifications. New items still show at the top of the page.",
};

/** One line that says what is switched on, so that the card can stay closed. */
function summary({ software, packages, every }: Remembered): string {
  const on = [...software.filter((s) => s.on).map((s) => (s.version ? `${s.name} ${s.version}` : s.name)), ...(packages.list.length > 0 ? [`${packages.list.length} packages`] : [])];
  const names = on.length === 0 ? "" : on.length > 3 ? `${on.slice(0, 2).join(", ")} and ${on.length - 2} more` : on.join(", ");
  const often = EVERY.find(([hours]) => hours === every && hours > 0)?.[1].toLowerCase();
  if (!names && !often) return "Switch on what you use, and see that news first.";
  return [names || "No software switched on", ...(often ? [`checks ${often}`] : [])].join(" · ");
}

function change(name: string, on: boolean) {
  if (!setSoftware(name, on)) toast.error("This list is full. Clear it first.");
}

/** The visitor's own software and how often to look. It lives on this device only; without it everything works as before. */
export function Remember() {
  const kept = useRemembered();
  const ready = useReady();
  const asked = useRouterState({ select: (state) => state.location.hash === "remember" });
  const [typed, setTyped] = useState("");
  const [refused, setRefused] = useState<NotifyState | null>(null);
  const own = kept.software.filter((s) => !QUICK.some((q) => q === s.name));
  const names = [...QUICK, ...own.map((s) => s.name)];
  const why = kept.every > 0 ? WHY_NOT[refused ?? (ready ? notifyState() : "ask")] : undefined;

  function add(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (setSoftware(typed, true)) setTyped("");
    else toast.error("Type the name of a product or its maker, such as Zimbra.");
  }
  async function switchNotify(on: boolean) {
    if (!on) {
      remember({ notify: false });
      return;
    }
    const state = await allowNotifications().catch(() => "none" as const);
    setRefused(state === "ready" || state === "ask" ? null : state);
    remember({ notify: state === "ready" });
  }

  return (
    <Disclosure id="remember" open={ready && asked} className="panel scroll-mt-24" label={<><span className="block text-base">Remember</span><span className="block text-sm font-normal text-muted-foreground">{summary(kept)}</span></>}>
      <div className="border-t pt-3 pb-2">
        <fieldset disabled={!ready}>
          <legend className="font-semibold">What do you use?</legend>
          <p className="mt-0.5 text-sm text-muted-foreground">News about it comes first. No account: this list stays on your device.</p>
          <div className="mt-2 grid grid-cols-2 gap-x-3 sm:grid-cols-3">
            {names.map((name) => <SquashSwitch key={name} checked={isOn(kept.software, name)} onChange={(on) => change(name, on)}><span className="[overflow-wrap:anywhere]">{name}{versionOf(kept.software, name) && <span className="text-muted-foreground"> {versionOf(kept.software, name)}</span>}</span></SquashSwitch>)}
          </div>
        </fieldset>
        <form onSubmit={add} className="mt-2">
          <label htmlFor="remember-name" className="text-sm text-muted-foreground">Something else, with your version if you know it</label>
          <div className="sil-front-input mt-1 bg-card">
            <input id="remember-name" value={typed} onChange={(event) => setTyped(event.target.value)} maxLength={80} autoComplete="off" autoCorrect="off" spellCheck={false} enterKeyHint="done" placeholder="ActiveMQ 6.2.3" />
            <button type="submit" disabled={!ready || typed.trim().length < 2}>Add <Plus size={15} aria-hidden="true" /></button>
          </div>
        </form>
        {own.length > 0 && <button type="button" onClick={() => remember({ software: [] })} className="mt-1 inline-flex min-h-11 cursor-pointer items-center text-sm font-medium underline underline-offset-4">Clear the list</button>}
        <PackageList ready={ready} />
        <fieldset disabled={!ready} className="mt-4 border-t pt-4">
          <legend className="float-left mb-2 w-full font-semibold">Look for news by itself</legend>
          <div className="clear-both mt-2 grid grid-cols-3 divide-x divide-input overflow-hidden rounded-lg border border-input bg-card">
            {EVERY.map(([hours, label]) => <button key={hours} type="button" aria-pressed={kept.every === hours} onClick={() => remember({ every: hours, tried: null, ...(hours === 0 ? { notify: false } : {}) })} className={`min-h-12 cursor-pointer px-1 text-sm font-medium transition-colors ${kept.every === hours ? "chosen" : "hover:bg-accent"}`}>{label}</button>)}
          </div>
          <p className="mt-2 text-sm leading-relaxed text-muted-foreground">This works while the site is open, also in another tab. Closed? Then nothing is checked, and it catches up when you open it again.</p>
        </fieldset>
        {kept.every > 0 && (
          <div className="mt-3">
            <SquashSwitch checked={kept.notify} onChange={(on) => void switchNotify(on)}>Notify me in this browser</SquashSwitch>
            <p className="text-sm leading-relaxed text-muted-foreground">{why ?? "Only for news about your software and high alerts. Without a list: for everything new."}</p>
          </div>
        )}
      </div>
    </Disclosure>
  );
}
