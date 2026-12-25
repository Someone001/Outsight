import { useEffect, useState, type ReactNode } from "react";
import { NavLink, useLocation } from "react-router-dom";
import { api } from "../api/client";

interface NavGroup {
  heading: string;
  items: { to: string; label: string; short: string; exact?: boolean; badgeKey?: "unread" }[];
}

const NAV_GROUPS: NavGroup[] = [
  {
    heading: "Monitor",
    items: [
      { to: "/", label: "Overview", short: "OV", exact: true },
      { to: "/assets", label: "Assets", short: "AS" },
      { to: "/graph", label: "Infrastructure Graph", short: "GR" },
      { to: "/drift", label: "Drift Timeline", short: "DR" },
    ],
  },
  {
    heading: "Operations",
    items: [
      { to: "/scans", label: "Domains & Scans", short: "DS" },
      { to: "/schedules", label: "Monitoring & Schedules", short: "MS" },
    ],
  },
  {
    heading: "Security",
    items: [
      { to: "/findings", label: "Findings", short: "FN" },
      { to: "/investigations", label: "Investigations", short: "IN" },
      { to: "/notifications", label: "Notifications", short: "NT", badgeKey: "unread" },
    ],
  },
  {
    heading: "Governance",
    items: [
      { to: "/audit", label: "Audit Logs", short: "AU" },
      { to: "/reports", label: "Reports", short: "RP" },
      { to: "/settings", label: "Settings", short: "ST" },
    ],
  },
];

export function AppShell({ children }: { children: ReactNode }) {
  const [compact, setCompact] = useState(false);
  const [mobileOpen, setMobileOpen] = useState(false);
  const [unread, setUnread] = useState(0);
  const location = useLocation();

  useEffect(() => {
    setMobileOpen(false);
  }, [location.pathname]);

  useEffect(() => {
    let active = true;
    const poll = () => {
      api
        .getUnreadCount()
        .then((r) => {
          if (active) setUnread(r.unread_count);
        })
        .catch(() => undefined);
    };
    poll();
    const timer = setInterval(poll, 30000);
    return () => {
      active = false;
      clearInterval(timer);
    };
  }, [location.pathname]);

  const currentLabel =
    NAV_GROUPS.flatMap((g) => g.items).find((i) =>
      i.exact ? location.pathname === i.to : location.pathname.startsWith(i.to),
    )?.label ?? "OUTSIGHT";

  const sidebarContent = (
    <div className="flex h-full flex-col">
      <div className="flex h-12 items-center justify-between border-b border-[#1e222b] px-3">
        <div className="flex items-center gap-2 overflow-hidden">
          <div className="flex h-6 w-6 shrink-0 items-center justify-center rounded border border-sky-500/40 bg-sky-500/15 font-mono text-[10px] font-bold text-sky-300">
            OS
          </div>
          {!compact && (
            <div className="truncate">
              <span className="text-xs font-semibold tracking-wider text-[#eceef2]">OUTSIGHT</span>
            </div>
          )}
        </div>
        <button
          type="button"
          onClick={() => setCompact((v) => !v)}
          title={compact ? "Expand sidebar" : "Collapse sidebar"}
          className="hidden rounded p-1 text-[10px] text-[#8b93a7] hover:bg-[#161920] hover:text-[#eceef2] lg:inline-block"
        >
          {compact ? "»" : "«"}
        </button>
      </div>

      <nav className="flex-1 overflow-y-auto px-2 py-3 space-y-4">
        {NAV_GROUPS.map((group) => (
          <div key={group.heading}>
            {!compact && (
              <p className="mb-1 px-2 text-[10px] font-medium uppercase tracking-wider text-[#5b6478]">
                {group.heading}
              </p>
            )}
            <div className="space-y-0.5">
              {group.items.map((item) => (
                <NavLink
                  key={item.to}
                  to={item.to}
                  end={item.exact}
                  title={compact ? item.label : undefined}
                  className={({ isActive }) =>
                    `flex items-center justify-between rounded px-2 py-1.5 text-xs font-medium transition ${
                      isActive
                        ? "bg-sky-500/12 text-sky-300"
                        : "text-[#9ca3b5] hover:bg-[#161920] hover:text-[#eceef2]"
                    }`
                  }
                >
                  <span className="flex items-center gap-2 truncate">
                    {compact ? (
                      <span className="mx-auto font-mono text-[10px]">{item.short}</span>
                    ) : (
                      <span className="truncate">{item.label}</span>
                    )}
                  </span>
                  {!compact && item.badgeKey === "unread" && unread > 0 && (
                    <span className="rounded bg-sky-500/20 px-1.5 py-0.2 font-mono text-[10px] text-sky-300 tabular-nums">
                      {unread}
                    </span>
                  )}
                </NavLink>
              ))}
            </div>
          </div>
        ))}
      </nav>

      <div className="border-t border-[#1e222b] px-3 py-2.5 text-[10px] text-[#5b6478]">
        {!compact ? "Local-First · SQLite" : "LF"}
      </div>
    </div>
  );

  return (
    <div className="flex min-h-screen bg-[#0a0b0e] text-[#eceef2]">
      {/* Desktop sidebar */}
      <aside
        className={`hidden shrink-0 border-r border-[#1e222b] bg-[#0d0f14] transition-all lg:block ${
          compact ? "w-14" : "w-56"
        }`}
      >
        <div className="sticky top-0 h-screen">{sidebarContent}</div>
      </aside>

      {/* Mobile sidebar drawer */}
      {mobileOpen && (
        <div className="fixed inset-0 z-40 flex lg:hidden">
          <div className="w-56 border-r border-[#1e222b] bg-[#0d0f14]">{sidebarContent}</div>
          <button
            type="button"
            aria-label="Close navigation"
            className="flex-1 bg-black/60"
            onClick={() => setMobileOpen(false)}
          />
        </div>
      )}

      {/* Main area */}
      <div className="flex min-w-0 flex-1 flex-col">
        <header className="sticky top-0 z-30 flex h-12 items-center justify-between border-b border-[#1e222b] bg-[#0a0b0e]/95 px-4 backdrop-blur lg:px-6">
          <div className="flex items-center gap-3">
            <button
              type="button"
              onClick={() => setMobileOpen(true)}
              className="rounded border border-[#2a303c] px-2 py-1 text-xs text-[#b4bccd] lg:hidden"
            >
              Menu
            </button>
            <span className="text-xs font-medium text-[#eceef2]">{currentLabel}</span>
          </div>
          <div className="flex items-center gap-2 text-[11px] text-[#8b93a7]">
            <span className="hidden sm:inline font-mono">127.0.0.1</span>
            <span className="rounded border border-[#1e222b] bg-[#111318] px-2 py-0.5 text-[10px] text-[#9ca3b5]">
              v0.1.0
            </span>
          </div>
        </header>

        <main className="mx-auto w-full max-w-[1440px] flex-1 px-4 py-5 lg:px-6">
          {children}
        </main>
      </div>
    </div>
  );
}
