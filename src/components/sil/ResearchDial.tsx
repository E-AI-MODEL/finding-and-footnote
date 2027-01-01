import * as Dialog from "@radix-ui/react-dialog";
import { ChevronLeft, ChevronRight, X } from "lucide-react";
import { useRef, useState, type ReactNode, type PointerEvent } from "react";

export function Sheet({
  title,
  children,
  onClose,
  compact = false,
}: {
  title: string;
  children: ReactNode;
  onClose: () => void;
  compact?: boolean;
}) {
  const [height, setHeight] = useState(compact ? 65 : 94);
  const drag = useRef<{ y: number; h: number } | null>(null);
  return (
    <Dialog.Root
      open
      onOpenChange={(open) => {
        if (!open) onClose();
      }}
    >
      <Dialog.Portal>
        <Dialog.Overlay className="sil-menu-overlay sil-glass" />
        <Dialog.Content
          className="sil-sheet"
          aria-describedby={undefined}
          style={{ height: height + "dvh" }}
        >
          <button
            type="button"
            className="sil-handle"
            aria-label="Resize panel"
            onClick={(e) => {
              if (!e.detail) setHeight(height < 50 ? 65 : height < 90 ? 97 : 30);
            }}
            onPointerDown={(e) => {
              drag.current = { y: e.clientY, h: height };
              e.currentTarget.setPointerCapture(e.pointerId);
            }}
            onPointerMove={(e) => {
              if (drag.current)
                setHeight(
                  Math.max(
                    15,
                    Math.min(
                      97,
                      drag.current.h + ((drag.current.y - e.clientY) * 100) / window.innerHeight,
                    ),
                  ),
                );
            }}
            onPointerCancel={() => {
              setHeight(drag.current?.h ?? 65);
              drag.current = null;
            }}
            onPointerUp={(e) => {
              const d = drag.current;
              drag.current = null;
              if (!d) return;
              if (Math.abs(d.y - e.clientY) < 4) setHeight(d.h < 50 ? 65 : d.h < 90 ? 97 : 30);
              else if (height < 21) onClose();
              else setHeight(height < 48 ? 30 : height < 81 ? 65 : 97);
            }}
          />
          <div className="flex items-center justify-between border-b px-5">
            <Dialog.Title className="text-lg font-semibold">{title}</Dialog.Title>
            <Dialog.Close className="grid size-11 place-items-center" aria-label="Close panel">
              <X size={19} />
            </Dialog.Close>
          </div>
          <div className="min-h-0 flex-1 overflow-y-auto overscroll-contain px-5 py-4">
            {children}
          </div>
        </Dialog.Content>
      </Dialog.Portal>
    </Dialog.Root>
  );
}

export const hourly = [...Array.from({ length: 24 }, (_, i) => i + 1), 72, 168, 720];
export const duration = (h: number) => (h > 24 && h % 24 === 0 ? h / 24 + "d" : h + "h");
const angle = (e: PointerEvent<SVGSVGElement>) => {
  const b = e.currentTarget.getBoundingClientRect();
  return Math.atan2(e.clientX - b.left - b.width / 2, b.bottom - e.clientY);
};
const ticks = Array.from({ length: 11 }, (_, i) => i - 5);
export function Wheel({
  label,
  values,
  index,
  change,
  counts,
}: {
  label: string;
  values: string[];
  index: number;
  change: (i: number) => void;
  counts?: number[];
}) {
  const drag = useRef<{ start: number; index: number; moved: boolean } | null>(null);
  const choose = (i: number) => {
    const next = Math.max(0, Math.min(values.length - 1, i));
    if (index !== next) {
      change(next);
      navigator.vibrate?.(5);
    }
  };
  return (
    <div className="sil-dial">
      <svg
        viewBox="0 0 340 172"
        role="slider"
        aria-label={label}
        tabIndex={0}
        aria-valuemin={0}
        aria-valuemax={values.length - 1}
        aria-valuenow={index}
        aria-valuetext={values[index]}
        onKeyDown={(e) => {
          if (["ArrowLeft", "ArrowRight", "ArrowUp", "ArrowDown", "Home", "End"].includes(e.key)) {
            e.preventDefault();
            choose(
              e.key === "Home"
                ? 0
                : e.key === "End"
                  ? values.length - 1
                  : index + (/Left|Down/.test(e.key) ? -1 : 1),
            );
          }
        }}
        onPointerDown={(e) => {
          drag.current = { start: angle(e), index, moved: false };
          e.currentTarget.setPointerCapture(e.pointerId);
        }}
        onPointerMove={(e) => {
          const d = drag.current;
          if (!d) return;
          const delta = d.start - angle(e);
          if (Math.abs(delta) > 0.06) d.moved = true;
          if (d.moved) choose(d.index + Math.round(delta / 0.29));
        }}
        onPointerUp={() => {
          const d = drag.current;
          if (d && !d.moved) choose(d.index + Math.round(d.start / 0.29));
          drag.current = null;
        }}
        onPointerCancel={() => {
          drag.current = null;
        }}
      >
        <path d="M12 171 A158 158 0 0 1 328 171" stroke="var(--border)" fill="none" />
        {ticks.map((n) => {
          const i = index + n,
            v = values[i],
            a = n * 0.29;
          if (!v) return null;
          return (
            <g
              key={n}
              transform="translate(170 171)"
              fill={n ? "var(--muted-foreground)" : "var(--dossier-red)"}
            >
              <g transform={"rotate(" + (a * 180) / Math.PI + ")"}>
                <rect
                  x="-2"
                  y="-158"
                  width="4"
                  height={n ? 10 + Math.min(18, (counts?.[i] ?? 0) * 3) : 29}
                  rx="2"
                />
                {n < 5 &&
                  i < values.length - 1 &&
                  [1, 2, 3, 4].map((k) => (
                    <rect
                      key={k}
                      transform={"rotate(" + k * 3.32 + ")"}
                      x="0"
                      y="-158"
                      width="1"
                      height="5"
                    />
                  ))}
              </g>
              <text
                x={Math.sin(a) * 110}
                y={-Math.cos(a) * 110 + 4}
                textAnchor="middle"
                fontSize="11"
              >
                {v.slice(0, 4)}
              </text>
            </g>
          );
        })}
        <path d="M93 171a77 77 0 0 1 154 0" fill="var(--secondary)" />
        <text
          x="170"
          y="146"
          textAnchor="middle"
          fontSize="25"
          fontWeight="650"
          fill="currentColor"
        >
          {counts?.[index] ?? values[index]}
        </text>
      </svg>
      <div className="flex items-center justify-between gap-2">
        <button
          type="button"
          aria-label="Previous value"
          disabled={!index}
          onClick={() => choose(index - 1)}
        >
          <ChevronLeft />
        </button>
        <strong className="text-center wrap-anywhere">{values[index]}</strong>
        <button
          type="button"
          aria-label="Next value"
          disabled={index >= values.length - 1}
          onClick={() => choose(index + 1)}
        >
          <ChevronRight />
        </button>
      </div>
    </div>
  );
}
export function PeriodDial({
  hours,
  choose,
  disabled = false,
}: {
  hours: number;
  choose: (h: number) => void;
  disabled?: boolean;
}) {
  const [open, setOpen] = useState(false);
  const [value, setValue] = useState(hours);
  return (
    <>
      <button
        type="button"
        disabled={disabled}
        className="sil-period"
        onClick={() => {
          setValue(hourly.includes(hours) ? hours : 24);
          setOpen(true);
        }}
      >
        Time · {hours ? duration(hours) : "Default"} <span>Adjust</span>
      </button>
      {open && (
        <Sheet title="Time period" onClose={() => setOpen(false)}>
          <Wheel
            label="Hours"
            index={Math.max(0, hourly.indexOf(value))}
            values={hourly.map(duration)}
            change={(i) => setValue(hourly[i] ?? hours)}
          />
          <div className="sil-picks">
            {hourly.map((h) => (
              <button type="button" key={h} aria-pressed={value === h} onClick={() => setValue(h)}>
                {duration(h)}
              </button>
            ))}
          </div>
          <button
            type="button"
            className="sil-apply"
            onClick={() => {
              choose(value);
              setOpen(false);
            }}
          >
            Apply
          </button>
        </Sheet>
      )}
    </>
  );
}
