import { createContext, useCallback, useContext, useState, type ButtonHTMLAttributes, type ReactNode } from "react";

export type BadgeTone = "neutral" | "info" | "success" | "warning" | "critical";

const BADGE_STYLES: Record<BadgeTone, string> = {
  neutral: "border-[#2a303c] bg-[#161920] text-[#b4bccd]",
  info: "border-sky-500/30 bg-sky-500/10 text-sky-300",
  success: "border-emerald-500/30 bg-emerald-500/10 text-emerald-300",
  warning: "border-amber-500/30 bg-amber-500/10 text-amber-300",
  critical: "border-red-500/30 bg-red-500/10 text-red-300",
};

const DOT_STYLES: Record<BadgeTone, string> = {
  neutral: "bg-[#6b7280]",
  info: "bg-sky-400",
  success: "bg-emerald-400",
  warning: "bg-amber-400",
  critical: "bg-red-400",
};

export function Badge({
  children,
  tone = "neutral",
  dot = false,
}: {
  children: ReactNode;
  tone?: BadgeTone;
  dot?: boolean;
}) {
  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded border px-1.5 py-0.5 text-[10px] font-medium tracking-wide uppercase whitespace-nowrap ${BADGE_STYLES[tone]}`}
    >
      {dot && <span className={`h-1.5 w-1.5 rounded-full ${DOT_STYLES[tone]}`} />}
      {children}
    </span>
  );
}

export function Panel({
  title,
  description,
  actions,
  children,
  className = "",
  padded = true,
}: {
  title?: string;
  description?: string;
  actions?: ReactNode;
  children: ReactNode;
  className?: string;
  padded?: boolean;
}) {
  return (
    <section className={`rounded-md border border-[#1e222b] bg-[#111318] ${className}`}>
      {(title || actions) && (
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#1e222b] px-4 py-2.5">
          <div>
            {title && <h3 className="text-xs font-semibold text-[#eceef2]">{title}</h3>}
            {description && <p className="mt-0.5 text-[11px] text-[#8b93a7]">{description}</p>}
          </div>
          {actions && <div className="flex items-center gap-2">{actions}</div>}
        </div>
      )}
      <div className={padded ? "p-4" : ""}>{children}</div>
    </section>
  );
}

export function Button({
  variant = "secondary",
  className = "",
  ...props
}: ButtonHTMLAttributes<HTMLButtonElement> & {
  variant?: "primary" | "secondary" | "danger" | "ghost";
}) {
  const styles = {
    primary: "border-sky-500/40 bg-sky-600 text-white hover:bg-sky-500",
    secondary: "border-[#2a303c] bg-[#161920] text-[#dce0ea] hover:bg-[#1e222b] hover:text-white",
    danger: "border-red-500/35 bg-red-500/10 text-red-300 hover:bg-red-500/20",
    ghost: "border-transparent bg-transparent text-[#8b93a7] hover:bg-[#161920] hover:text-[#eceef2]",
  }[variant];
  return (
    <button
      {...props}
      className={`inline-flex items-center justify-center rounded border px-2.5 py-1.5 text-xs font-medium transition focus:outline-none focus:ring-1 focus:ring-sky-500 disabled:cursor-not-allowed disabled:opacity-40 ${styles} ${className}`}
    />
  );
}

export function EmptyState({
  title,
  message,
  action,
}: {
  title: string;
  message: string;
  action?: ReactNode;
}) {
  return (
    <div className="rounded-md border border-dashed border-[#2a303c] bg-[#111318]/60 px-6 py-10 text-center">
      <h3 className="text-sm font-medium text-[#eceef2]">{title}</h3>
      <p className="mx-auto mt-1 max-w-md text-xs text-[#8b93a7]">{message}</p>
      {action && <div className="mt-4">{action}</div>}
    </div>
  );
}

export function ErrorBanner({ message }: { message: string }) {
  return (
    <div
      role="alert"
      className="rounded-md border border-red-500/30 bg-red-950/25 px-3.5 py-2.5 text-xs text-red-200"
    >
      <span className="font-semibold text-red-300">Error:</span> {message}
    </div>
  );
}

export function SkeletonRows({ rows = 4 }: { rows?: number }) {
  return (
    <div className="space-y-2 rounded-md border border-[#1e222b] bg-[#111318] p-4">
      {Array.from({ length: rows }).map((_, i) => (
        <div key={i} className="h-7 w-full animate-pulse rounded bg-[#161920]" />
      ))}
    </div>
  );
}

interface ToastMessage {
  id: number;
  text: string;
  tone: "info" | "success" | "error";
}

interface ToastCtx {
  notify: (text: string, tone?: "info" | "success" | "error") => void;
}

const ToastContext = createContext<ToastCtx>({ notify: () => undefined });

export function ToastProvider({ children }: { children: ReactNode }) {
  const [toasts, setToasts] = useState<ToastMessage[]>([]);

  const notify = useCallback((text: string, tone: "info" | "success" | "error" = "info") => {
    const id = Date.now() + Math.random();
    setToasts((prev) => [...prev.slice(-3), { id, text, tone }]);
    setTimeout(() => {
      setToasts((prev) => prev.filter((t) => t.id !== id));
    }, 3600);
  }, []);

  return (
    <ToastContext.Provider value={{ notify }}>
      {children}
      <div className="fixed right-4 bottom-4 z-50 flex flex-col gap-2">
        {toasts.map((t) => (
          <div
            key={t.id}
            className={`rounded-md border px-3 py-2 text-xs shadow-lg ${
              t.tone === "success"
                ? "border-emerald-500/40 bg-[#111816] text-emerald-200"
                : t.tone === "error"
                  ? "border-red-500/40 bg-[#1b1214] text-red-200"
                  : "border-[#2a303c] bg-[#161920] text-[#eceef2]"
            }`}
          >
            {t.text}
          </div>
        ))}
      </div>
    </ToastContext.Provider>
  );
}

export function useToast() {
  return useContext(ToastContext);
}
