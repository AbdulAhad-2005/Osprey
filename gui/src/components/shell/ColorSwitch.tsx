"use client";

import { useEffect, useRef, useState } from "react";
import { Palette, Check } from "lucide-react";
import { cn } from "@/lib/cn";

export type Hue = "blue" | "red" | "green";
const HUES: Hue[] = ["blue", "red", "green"];
const SWATCH: Record<Hue, string> = { blue: "#4b8cff", red: "#f85149", green: "#22ff6b" };
const LABEL: Record<Hue, string> = { blue: "Blue", red: "Red", green: "Green" };

/** Accent-colour switch. A button that opens a small menu listing every
 *  theme (blue/red/green) so any one can be picked directly, rather than
 *  cycling through them blind. The chosen hue is applied as `data-hue` on
 *  <html> (see globals.css) and persisted; pre-paint restore lives in
 *  layout.tsx's boot script, so there's no flash on load. */
export function ColorSwitch({ className = "btn-ghost p-1" }: { className?: string }) {
  const [hue, setHue] = useState<Hue | null>(null);
  const [open, setOpen] = useState(false);
  const ref = useRef<HTMLDivElement>(null);

  useEffect(() => {
    const current = document.documentElement.getAttribute("data-hue") as Hue | null;
    setHue(current && HUES.includes(current) ? current : "blue");
  }, []);

  useEffect(() => {
    if (!open) return;
    function onDown(e: MouseEvent) {
      if (ref.current && !ref.current.contains(e.target as Node)) setOpen(false);
    }
    function onKey(e: KeyboardEvent) {
      if (e.key === "Escape") setOpen(false);
    }
    document.addEventListener("mousedown", onDown);
    document.addEventListener("keydown", onKey);
    return () => {
      document.removeEventListener("mousedown", onDown);
      document.removeEventListener("keydown", onKey);
    };
  }, [open]);

  function choose(next: Hue) {
    if (next === "blue") {
      document.documentElement.removeAttribute("data-hue");
    } else {
      document.documentElement.setAttribute("data-hue", next);
    }
    try {
      localStorage.setItem("osprey-hue", next);
    } catch {}
    setHue(next);
    setOpen(false);
  }

  const active = hue ?? "blue";
  return (
    <div ref={ref} className="relative">
      <button
        onClick={() => setOpen((v) => !v)}
        className={className}
        title={`Accent colour: ${LABEL[active]}`}
        aria-label="Switch accent colour"
        aria-haspopup="menu"
        aria-expanded={open}
      >
        <span className="relative inline-flex">
          <Palette size={19} />
          <span
            className="absolute -bottom-0.5 -right-0.5 h-2 w-2 rounded-full ring-1 ring-surface"
            style={{ background: SWATCH[active] }}
          />
        </span>
      </button>
      {open && (
        <div
          role="menu"
          className="glass absolute bottom-0 left-full z-20 ml-2 w-36 rounded-xl p-1"
        >
          {HUES.map((h) => (
            <button
              key={h}
              role="menuitemradio"
              aria-checked={h === active}
              onClick={() => choose(h)}
              className={cn(
                "flex w-full items-center gap-2.5 rounded-lg px-2.5 py-2 text-sm transition-colors",
                h === active ? "bg-ink/[0.06] text-ink font-medium" : "text-ink-dim hover:bg-ink/[0.06] hover:text-ink",
              )}
            >
              <span
                className="h-3 w-3 flex-none rounded-full ring-1 ring-black/10"
                style={{ background: SWATCH[h] }}
              />
              <span className="flex-1 text-left">{LABEL[h]}</span>
              {h === active && <Check size={14} />}
            </button>
          ))}
        </div>
      )}
    </div>
  );
}
