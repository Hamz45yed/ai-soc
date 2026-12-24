import type { LucideIcon } from "lucide-react";
import type { ReactNode } from "react";
import { cn } from "../lib/format";

export function EmptyState({
  icon: Icon,
  title,
  text,
  action,
  compact = false,
  className,
  titleLevel = 3,
}: {
  icon: LucideIcon;
  title: string;
  text?: string;
  action?: ReactNode;
  compact?: boolean;
  className?: string;
  /** Use 1 when this empty state is the page's only heading (not-found / error screens). */
  titleLevel?: 1 | 2 | 3;
}) {
  const Heading = `h${titleLevel}` as "h1" | "h2" | "h3";
  return (
    <div className={cn("empty", compact && "empty--compact", className)}>
      <span className="empty__icon" aria-hidden="true">
        <Icon size={compact ? 18 : 22} strokeWidth={1.8} />
      </span>
      <Heading className="empty__title">{title}</Heading>
      {text ? <p className="empty__text">{text}</p> : null}
      {action ? <div className="empty__action">{action}</div> : null}
    </div>
  );
}

export function Spinner({ size = 15, className }: { size?: number; className?: string }) {
  return (
    <svg
      className={cn("spinner", className)}
      width={size}
      height={size}
      viewBox="0 0 24 24"
      fill="none"
      aria-hidden="true"
    >
      <circle cx="12" cy="12" r="9" stroke="currentColor" strokeOpacity="0.25" strokeWidth="2.5" />
      <path d="M21 12a9 9 0 0 0-9-9" stroke="currentColor" strokeWidth="2.5" strokeLinecap="round" />
    </svg>
  );
}

export function Skeleton({ width, height, radius, className }: { width?: string | number; height?: number; radius?: number; className?: string }) {
  return (
    <span
      className={cn("skeleton", className)}
      style={{ width, height, borderRadius: radius }}
      aria-hidden="true"
    />
  );
}
