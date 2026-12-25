import * as SwitchPrimitive from "@radix-ui/react-switch";
import { Check, Copy, Search, X } from "lucide-react";
import { useEffect, useId, useRef, useState, type ReactNode } from "react";

import { copyText } from "@/lib/sil.actions";
import { cn } from "@/lib/utils";

/**
 * A row of choices with one marker that glides to the chosen one. Children mark the chosen
 * element with data-glide="on"; activeKey tells the bar when to measure again.
 */
export function GlideBar({ activeKey, className, children }: { activeKey: string; className?: string; children: ReactNode }) {
  const ref = useRef<HTMLDivElement>(null);
  const [box, setBox] = useState<{ left: number; top: number; width: number; height: number } | null>(null);
  useEffect(() => {
    const el = ref.current;
    if (!el) return;
    const measure = () => {
      const active = el.querySelector<HTMLElement>('[data-glide="on"]');
      setBox(active ? { left: active.offsetLeft, top: active.offsetTop, width: active.offsetWidth, height: active.offsetHeight } : null);
    };
    measure();
    const observer = new ResizeObserver(measure);
    observer.observe(el);
    for (const child of el.children) observer.observe(child);
    return () => observer.disconnect();
  }, [activeKey]);
  return (
    <div ref={ref} className={cn("relative isolate", className)}>
      <span
        aria-hidden="true"
        className="absolute left-0 top-0 -z-10 rounded-lg border bg-card transition-[transform,width,height,opacity] duration-300 ease-[cubic-bezier(0.3,1.25,0.5,1)]"
        style={box ? { width: box.width, height: box.height, transform: `translate(${box.left}px, ${box.top}px)` } : { opacity: 0, width: 0 }}
      />
      {children}
    </div>
  );
}

const HOLD_MS = 900;

/**
 * Confirms by holding: the button fills while pressed and fires when full. With a keyboard or
 * assistive technology it asks for a second press instead.
 */
export function HoldButton({
  label,
  busyLabel,
  busy,
  onConfirm,
}: {
  label: string;
  busyLabel: string;
  busy: boolean;
  onConfirm: () => void;
}) {
  const [holding, setHolding] = useState(false);
  const [armed, setArmed] = useState(false);
  const [hint, setHint] = useState(false);
  const timer = useRef<number | null>(null);
  const fired = useRef(false);
  const hintId = useId();

  function release() {
    if (timer.current !== null) window.clearTimeout(timer.current);
    timer.current = null;
    setHolding(false);
  }
  useEffect(() => () => {
    if (timer.current !== null) window.clearTimeout(timer.current);
  }, []);
  useEffect(() => {
    if (!armed) return;
    const t = window.setTimeout(() => setArmed(false), 5000);
    return () => window.clearTimeout(t);
  }, [armed]);

  return (
    <div className="flex flex-col items-stretch gap-1.5 sm:items-end">
      <button
        type="button"
        disabled={busy}
        aria-describedby={hintId}
        onPointerDown={(event) => {
          if (event.button !== 0) return;
          fired.current = false;
          setHolding(true);
          timer.current = window.setTimeout(() => {
            fired.current = true;
            release();
            onConfirm();
          }, HOLD_MS);
        }}
        onPointerUp={release}
        onPointerLeave={release}
        onPointerCancel={release}
        onContextMenu={(event) => event.preventDefault()}
        onClick={(event) => {
          if (fired.current) return;
          if (event.detail !== 0) {
            setHint(true);
            return;
          }
          if (armed) onConfirm();
          else setArmed(true);
        }}
        className="relative h-11 cursor-pointer touch-none overflow-hidden rounded-lg border border-brand bg-card px-5 text-sm font-medium text-brand select-none disabled:cursor-not-allowed disabled:opacity-60"
      >
        <span
          aria-hidden="true"
          className="absolute inset-0 origin-left bg-brand-soft ease-linear"
          style={{ transform: `scaleX(${holding ? 1 : 0})`, transitionProperty: "transform", transitionDuration: holding ? `${HOLD_MS}ms` : "160ms" }}
        />
        <span className="relative">{busy ? busyLabel : armed ? "Press again to confirm" : label}</span>
      </button>
      <p id={hintId} className={cn("text-xs", hint ? "font-medium text-foreground" : "text-muted-foreground")}>
        Hold the button for one second.
      </p>
    </div>
  );
}

/** A switch whose knob stretches while pressed. */
export function SquashSwitch({ checked, onChange, children }: { checked: boolean; onChange: (value: boolean) => void; children: ReactNode }) {
  const id = useId();
  return (
    <div className="flex min-h-11 items-center gap-3">
      <SwitchPrimitive.Root
        id={id}
        checked={checked}
        onCheckedChange={onChange}
        className="group inline-flex h-7 w-12 shrink-0 cursor-pointer items-center rounded-full border border-input bg-secondary px-[3px] transition-colors data-[state=checked]:border-[var(--dossier-red)] data-[state=checked]:bg-card"
      >
        <SwitchPrimitive.Thumb className="block h-5 w-5 rounded-full border border-input bg-card transition-[width,transform,background-color,border-color] duration-200 ease-[cubic-bezier(0.3,1.4,0.5,1)] group-active:w-7 data-[state=checked]:translate-x-5 data-[state=checked]:border-transparent data-[state=checked]:bg-[var(--dossier-red)] group-active:data-[state=checked]:translate-x-3" />
      </SwitchPrimitive.Root>
      <label htmlFor={id} className="cursor-pointer text-sm">
        {children}
      </label>
    </div>
  );
}

/** A round search button that opens into a field. */
export function ExpandSearch({
  value,
  onChange,
  label,
  placeholder,
}: {
  value: string;
  onChange: (value: string) => void;
  label: string;
  placeholder: string;
}) {
  const [focused, setFocused] = useState(false);
  const input = useRef<HTMLInputElement>(null);
  const open = focused || value !== "";
  return (
    <div
      className={cn(
        "flex h-11 w-full items-center overflow-hidden rounded-lg border border-input bg-card transition-[max-width] duration-300 ease-[cubic-bezier(0.3,1.15,0.5,1)] focus-within:outline-2 focus-within:outline-offset-2 focus-within:outline-ring",
        open ? "max-w-xl" : "max-w-11",
      )}
    >
      <button
        type="button"
        aria-label={label}
        aria-expanded={open}
        tabIndex={open ? -1 : 0}
        onClick={() => input.current?.focus()}
        className="grid size-11 shrink-0 cursor-pointer place-items-center rounded-lg outline-hidden"
      >
        <Search className="size-4" aria-hidden="true" />
      </button>
      <input
        ref={input}
        type="text"
        inputMode="search"
        enterKeyHint="search"
        aria-label={label}
        value={value}
        placeholder={placeholder}
        tabIndex={open ? 0 : -1}
        onFocus={() => setFocused(true)}
        onBlur={() => setFocused(false)}
        onChange={(event) => onChange(event.target.value)}
        className="h-full min-w-0 flex-1 bg-transparent text-base outline-hidden placeholder:text-muted-foreground"
      />
      {value !== "" && (
        <button
          type="button"
          aria-label="Clear search"
          onClick={() => {
            onChange("");
            input.current?.blur();
          }}
          className="grid size-11 shrink-0 cursor-pointer place-items-center rounded-lg"
        >
          <X className="size-4" aria-hidden="true" />
        </button>
      )}
    </div>
  );
}

/** Copies a text; the icon turns into a tick for a moment. With children it is a labelled pill. */
export function CopyButton({ text, label, done, children, className }: { text: string; label: string; done?: string; children?: ReactNode; className?: string }) {
  const [ok, setOk] = useState(false);
  useEffect(() => {
    if (!ok) return;
    const t = window.setTimeout(() => setOk(false), 1600);
    return () => window.clearTimeout(t);
  }, [ok]);
  const Icon = ok ? Check : Copy;
  return (
    <button
      type="button"
      aria-label={children ? undefined : label}
      onClick={() => void copyText(text, done).then(setOk)}
      className={cn(
        "press inline-flex h-9 shrink-0 cursor-pointer items-center justify-center gap-1.5 rounded-lg border border-input bg-card text-[13px] font-medium hover:bg-accent",
        children ? "px-3.5" : "w-9",
        className,
      )}
    >
      <Icon className="size-3.5" aria-hidden="true" />
      {children}
    </button>
  );
}

export function Notice({ title, children, action }: { title: string; children: ReactNode; action?: ReactNode }) {
  return (
    <div role="alert" className="rounded-2xl border border-brand/40 bg-card p-5">
      <h2 className="text-lg font-semibold">{title}</h2>
      <div className="mt-2 text-[15px] leading-relaxed">{children}</div>
      {action && <div className="mt-4 flex flex-wrap gap-2">{action}</div>}
    </div>
  );
}

export function Chip({ children, className }: { children: ReactNode; className?: string }) {
  return (
    <span className={cn("inline-flex h-7 items-center gap-1.5 rounded-lg border bg-card px-2.5 text-xs font-medium", className)}>{children}</span>
  );
}
