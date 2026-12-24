import type { DashboardRange, Severity, TapeBucket } from "@sable/shared";
import { useMemo, useState } from "react";

const SEGMENTS: Array<{ key: Severity; label: string }> = [
  { key: "low", label: "Low" },
  { key: "medium", label: "Medium" },
  { key: "high", label: "High" },
  { key: "critical", label: "Critical" },
];

function bucketLabel(bucket: TapeBucket, range: DashboardRange): string {
  const start = new Date(bucket.start);
  if (range === "7d") {
    return start.toLocaleDateString(undefined, { weekday: "short", month: "short", day: "numeric" });
  }
  const end = new Date(bucket.end);
  const from = start.toLocaleTimeString(undefined, { hour: "2-digit", minute: "2-digit" });
  const to = end.toLocaleTimeString(undefined, { hour: "2-digit", minute: "2-digit" });
  const day = start.toLocaleDateString(undefined, { weekday: "short" });
  return `${day} ${from}–${to}`;
}

function axisLabel(bucket: TapeBucket, range: DashboardRange): string {
  const start = new Date(bucket.start);
  if (range === "7d") return start.toLocaleDateString(undefined, { weekday: "short" });
  return start.toLocaleTimeString(undefined, { hour: "2-digit", minute: "2-digit" });
}

export function ShiftTape({ buckets, range }: { buckets: TapeBucket[]; range: DashboardRange }) {
  const [hovered, setHovered] = useState<number | null>(null);

  const { max, ticks } = useMemo(() => {
    const highest = Math.max(1, ...buckets.map((bucket) => bucket.total));
    const rounded = Math.max(4, Math.ceil(highest / 4) * 4);
    return {
      max: rounded,
      ticks: [rounded, rounded * 0.75, rounded * 0.5, rounded * 0.25, 0],
    };
  }, [buckets]);

  const xLabels = useMemo(() => {
    if (buckets.length === 0) return [];
    const last = buckets.length - 1;
    if (range === "7d" || buckets.length !== 24) {
      return buckets.map((bucket, index) => ({ index, text: axisLabel(bucket, range), minor: false }));
    }
    const indices = new Set<number>([0, 12, last]);
    for (let i = 6; i < buckets.length; i += 6) indices.add(i);
    return [...indices]
      .filter((index) => index >= 0 && index < buckets.length)
      .sort((a, b) => a - b)
      .map((index) => ({
        index,
        text: index === last ? "Now" : axisLabel(buckets[index], range),
        // On narrow screens only the start, midpoint and "Now" labels remain.
        minor: index !== 0 && index !== 12 && index !== last,
      }));
  }, [buckets, range]);

  const active = hovered != null ? buckets[hovered] : null;
  const activeLabel = hovered != null && active ? bucketLabel(active, range) : "";
  const total = buckets.reduce((sum, bucket) => sum + bucket.total, 0);

  if (buckets.length === 0) {
    return <div className="tape-empty">No alert volume to chart yet.</div>;
  }

  return (
    <div className={`tape${buckets.length <= 7 ? " tape--wide" : ""}`} onMouseLeave={() => setHovered(null)}>
      <div className="tape__yaxis" aria-hidden="true">
        {ticks.map((tick, index) => (
          <span key={index}>{Number.isInteger(tick) ? tick : tick.toFixed(1)}</span>
        ))}
      </div>
      <div className="tape__plot">
        <div className="tape__grid" aria-hidden="true">
          {ticks.map((_, index) => (
            <i key={index} />
          ))}
        </div>
        <div className="tape__bars" role="group" aria-label={`Alert volume; ${total} alerts in view`}>
          {buckets.map((bucket, index) => {
            const heightPct = bucket.total === 0 ? 0 : Math.max(4, (bucket.total / max) * 100);
            const isActive = hovered === index;
            return (
              <button
                key={`${range}-${index}`}
                type="button"
                className={`tape__col${isActive ? " is-active" : ""}${bucket.total === 0 ? " is-empty" : ""}`}
                style={{ ["--i" as string]: index }}
                aria-label={`${bucketLabel(bucket, range)}: ${bucket.total} alerts — ${bucket.critical} critical, ${bucket.high} high, ${bucket.medium} medium, ${bucket.low} low`}
                onMouseEnter={() => setHovered(index)}
                onFocus={() => setHovered(index)}
                onBlur={() => setHovered((current) => (current === index ? null : current))}
              >
                <span className="tape__bar" style={{ height: `${heightPct}%` }}>
                  {SEGMENTS.map((segment) =>
                    bucket[segment.key] > 0 ? (
                      <i
                        key={segment.key}
                        className={`tape__seg tape__seg--${segment.key}`}
                        style={{ flexGrow: bucket[segment.key] }}
                      />
                    ) : null,
                  )}
                </span>
              </button>
            );
          })}
        </div>

        {active && hovered != null ? (
          <div
            className="tape__tooltip"
            style={{ left: `clamp(86px, ${((hovered + 0.5) / buckets.length) * 100}%, calc(100% - 86px))` }}
            role="status"
          >
            <p className="tape__tooltip-title">{activeLabel}</p>
            <p className="tape__tooltip-total">
              <strong>{active.total}</strong> {active.total === 1 ? "alert" : "alerts"}
            </p>
            <div className="tape__tooltip-grid">
              {[...SEGMENTS].reverse().map((segment) => (
                <span key={segment.key} className={`tape__key tape__key--${segment.key}`}>
                  <i /> {segment.label} <b>{active[segment.key]}</b>
                </span>
              ))}
            </div>
          </div>
        ) : null}
      </div>
      <div className="tape__xaxis" aria-hidden="true">
        {xLabels.map((label) => (
          <span
            key={label.index}
            className={label.minor ? "is-minor" : undefined}
            style={{ left: `${((label.index + 0.5) / buckets.length) * 100}%` }}
          >
            {label.text}
          </span>
        ))}
      </div>
    </div>
  );
}
