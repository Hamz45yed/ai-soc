interface MarkProps {
  size?: number;
  className?: string;
}

/** Sable's symbol: a watchful eye over a small perch. Drawn as crisp strokes, never an emoji. */
export function Mark({ size = 28, className }: MarkProps) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 32 32"
      fill="none"
      className={className}
      aria-hidden="true"
      focusable="false"
    >
      <path
        d="M16 4.5c5.4 0 10 3.6 12 8.6-2 5-6.6 8.6-12 8.6S6 18.1 4 13.1C6 8.1 10.6 4.5 16 4.5Z"
        stroke="currentColor"
        strokeWidth="2"
        strokeLinejoin="round"
      />
      <circle cx="16" cy="13.1" r="3.3" fill="currentColor" />
      <path
        d="M9 23.2c2.1 2.9 4.5 4.3 7 4.3s4.9-1.4 7-4.3"
        stroke="currentColor"
        strokeWidth="2"
        strokeLinecap="round"
      />
    </svg>
  );
}
