import ReactMarkdown from "react-markdown";
import { Link } from "react-router-dom";
import { cn } from "../lib/format";

/**
 * Renders Sable's markdown. Internal links stay inside the SPA; raw HTML is
 * never rendered (react-markdown escapes it by default) and remote images are
 * dropped so untrusted telemetry cannot beacon out from the chat transcript.
 */
export function Markdown({ children, className }: { children: string; className?: string }) {
  return (
    <div className={cn("markdown", className)}>
      <ReactMarkdown
        components={{
          a: ({ href, children: label }) => {
            if (href && href.startsWith("/")) {
              return <Link to={href}>{label}</Link>;
            }
            return (
              <a href={href} target="_blank" rel="noopener noreferrer">
                {label}
              </a>
            );
          },
          img: () => null,
        }}
      >
        {children}
      </ReactMarkdown>
    </div>
  );
}
