import { useEffect, useRef, type PointerEvent as ReactPointerEvent, type ReactNode } from "react";

import { cn } from "@/lib/utils";

function calm(): boolean {
  return window.matchMedia("(prefers-reduced-motion: reduce)").matches;
}

/** Pulls its content a little towards a mouse pointer that comes near. Touch leaves it alone. */
export function Magnetic({ children, className }: { children: ReactNode; className?: string }) {
  const inner = useRef<HTMLSpanElement>(null);
  function move(event: ReactPointerEvent<HTMLSpanElement>) {
    const el = inner.current;
    if (!el || event.pointerType !== "mouse" || calm()) return;
    const box = event.currentTarget.getBoundingClientRect();
    const x = (event.clientX - (box.left + box.width / 2)) * 0.3;
    const y = (event.clientY - (box.top + box.height / 2)) * 0.3;
    el.style.transform = `translate(${x.toFixed(1)}px, ${y.toFixed(1)}px)`;
  }
  function rest() {
    if (inner.current) inner.current.style.transform = "";
  }
  return (
    <span onPointerMove={move} onPointerLeave={rest} className={cn("inline-grid", className)}>
      <span ref={inner} className="inline-grid transition-transform duration-200 ease-[cubic-bezier(0.3,1.4,0.5,1)]">
        {children}
      </span>
    </span>
  );
}

/** A list whose rows (class tilt-row) lean with the speed of scrolling and settle when it stops. */
export function TiltList({ children, className, label }: { children: ReactNode; className?: string; label?: string }) {
  const ref = useRef<HTMLUListElement>(null);
  useEffect(() => {
    const el = ref.current;
    if (!el || calm()) return;
    let lastY = window.scrollY;
    let lastT = performance.now();
    let timer = 0;
    const onScroll = () => {
      const t = performance.now();
      const speed = (window.scrollY - lastY) / Math.max(t - lastT, 8);
      lastY = window.scrollY;
      lastT = t;
      el.style.setProperty("--tilt", Math.max(-8, Math.min(8, -speed * 5)).toFixed(2));
      window.clearTimeout(timer);
      timer = window.setTimeout(() => el.style.setProperty("--tilt", "0"), 90);
    };
    window.addEventListener("scroll", onScroll, { passive: true });
    return () => {
      window.removeEventListener("scroll", onScroll);
      window.clearTimeout(timer);
    };
  }, []);
  return (
    <ul ref={ref} aria-label={label} className={className}>
      {children}
    </ul>
  );
}

const RING = 2 * Math.PI * 18;

/** A ring that fills with the given share (0 to 1); without a share it turns. */
export function ProgressRing({ share, children }: { share: number | null; children?: ReactNode }) {
  return (
    <span className="relative grid size-11 place-items-center">
      <svg viewBox="0 0 44 44" aria-hidden="true" className={cn("absolute inset-0 size-full -rotate-90", share === null && "animate-spin")}>
        <circle cx="22" cy="22" r="18" fill="none" stroke="currentColor" strokeWidth="3" opacity="0.25" />
        <circle
          cx="22"
          cy="22"
          r="18"
          fill="none"
          stroke="currentColor"
          strokeWidth="3"
          strokeLinecap="round"
          strokeDasharray={RING}
          strokeDashoffset={RING * (1 - (share ?? 0.28))}
          className="transition-[stroke-dashoffset] duration-700 ease-out"
        />
      </svg>
      {children}
    </span>
  );
}

/** Keeps a result, or lets it go again. The word says which of the two it is now. */
export function SaveButton({ on, busy, onChange }: { on: boolean; busy: boolean; onChange: (value: boolean) => void }) {
  return (
    <button
      type="button"
      aria-pressed={on}
      disabled={busy}
      onClick={() => onChange(!on)}
      className={cn("press inline-flex h-9 shrink-0 cursor-pointer items-center rounded-lg border px-3.5 text-[13px] font-medium disabled:cursor-not-allowed", on ? "border-primary/40 bg-brand-soft text-brand" : "border-input bg-card hover:bg-accent")}
    >
      {on ? "Saved" : "Save"}
    </button>
  );
}
