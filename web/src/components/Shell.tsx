import {
  useEffect,
  useId,
  useMemo,
  useRef,
  useState,
  type KeyboardEvent as ReactKeyboardEvent,
  type ReactNode,
} from "react";
import type { UserRole } from "../api";

export type WorkspaceId =
  | "active"
  | "swarm"
  | "benches"
  | "capabilities"
  | "admin";

export type ThemeMode = "light" | "dark";
export type ToastKind = "ok" | "warn" | "error";

export interface SwitcherBenchItem {
  sandboxId: string;
  ownerLabel: string;
  label: string;
  status: string;
  runtimeName?: string;
  switchPath?: string;
  isOwn: boolean;
}

export interface ShellToast {
  id: string;
  message: string;
  kind: ToastKind;
}

export interface StorageSummary {
  usedGiB: string;
  limitGiB: string;
  usedInodes: string;
  limitInodes: string;
}

export interface ShellProps {
  workspace: WorkspaceId;
  onWorkspaceChange: (workspace: WorkspaceId) => void;
  theme: ThemeMode;
  onToggleTheme: () => void;
  username: string | null;
  role: UserRole | null;
  activeBenchLabel: string;
  activeBenchStatus: string;
  activeRuntimeName: string;
  isGuestSession: boolean;
  guestOwnerLabel?: string;
  onReturnOwnBench?: () => void;
  benches?: SwitcherBenchItem[];
  onSelectBench?: (sandboxId: string) => void | boolean | Promise<boolean | void>;
  onShareBench?: () => void;
  storageSummary?: StorageSummary;
  swarmBadgeCount?: number;
  benchesBadgeCount?: number;
  adminBadgeCount?: number;
  signedOut: boolean;
  signedOutError?: string | null;
  signedOutMessage?: string;
  signingIn?: boolean;
  onSignOut: () => void;
  onSignInAgain: () => void;
  originHost?: string;
  toasts?: ShellToast[];
  children: ReactNode;
}

interface PaletteEntry {
  id: string;
  title: string;
  meta: string;
  keywords: string;
  onSelect: () => void;
}

const WORKSPACE_NAV: Array<{
  id: WorkspaceId;
  label: string;
  mobileLabel: string;
  adminOnly?: boolean;
}> = [
  { id: "active", label: "Active Bench", mobileLabel: "Bench" },
  { id: "swarm", label: "State & Swarm", mobileLabel: "Swarm" },
  { id: "benches", label: "Benches & Invites", mobileLabel: "Benches" },
  { id: "capabilities", label: "Capabilities", mobileLabel: "Keys" },
  {
    id: "admin",
    label: "Operator Console",
    mobileLabel: "Admin",
    adminOnly: true,
  },
];

function statusDotClass(status: string): string {
  const normalized = status.trim().toLowerCase();
  if (
    normalized === "provisioning" ||
    normalized === "starting" ||
    normalized === "upgrading"
  ) {
    return "status-dot amber";
  }
  if (
    normalized === "error" ||
    normalized === "unavailable" ||
    normalized === "stopped"
  ) {
    return "status-dot red";
  }
  return "status-dot";
}

function NavIcon({ id }: { id: WorkspaceId }) {
  switch (id) {
    case "active":
      return (
        <svg
          width="16"
          height="16"
          viewBox="0 0 24 24"
          fill="none"
          stroke="currentColor"
          strokeWidth="1.8"
          aria-hidden="true"
        >
          <rect x="3" y="4" width="18" height="16" />
          <path d="M7 9l3 3-3 3M13 15h4" />
        </svg>
      );
    case "swarm":
      return (
        <svg
          width="16"
          height="16"
          viewBox="0 0 24 24"
          fill="none"
          stroke="currentColor"
          strokeWidth="1.8"
          aria-hidden="true"
        >
          <circle cx="6" cy="6" r="2.5" />
          <circle cx="18" cy="6" r="2.5" />
          <circle cx="12" cy="18" r="2.5" />
          <path d="M8.5 6h7M7.5 8l3.5 7.5M16.5 8L13 15.5" />
        </svg>
      );
    case "benches":
      return (
        <svg
          width="16"
          height="16"
          viewBox="0 0 24 24"
          fill="none"
          stroke="currentColor"
          strokeWidth="1.8"
          aria-hidden="true"
        >
          <rect x="3" y="4" width="8" height="7" />
          <rect x="13" y="4" width="8" height="7" />
          <rect x="3" y="13" width="8" height="7" />
          <rect x="13" y="13" width="8" height="7" />
        </svg>
      );
    case "capabilities":
      return (
        <svg
          width="16"
          height="16"
          viewBox="0 0 24 24"
          fill="none"
          stroke="currentColor"
          strokeWidth="1.8"
          aria-hidden="true"
        >
          <path d="M15 7a4 4 0 1 1-7.5 2H3v4h2v2h4v-2l1.5-1.5" />
          <circle cx="15" cy="7" r="1" />
        </svg>
      );
    case "admin":
      return (
        <svg
          width="16"
          height="16"
          viewBox="0 0 24 24"
          fill="none"
          stroke="currentColor"
          strokeWidth="1.8"
          aria-hidden="true"
        >
          <path d="M12 3l8 4v6c0 4.5-3.4 7.5-8 8.5-4.6-1-8-4-8-8.5V7l8-4z" />
        </svg>
      );
  }
}

export function Shell({
  workspace,
  onWorkspaceChange,
  theme,
  onToggleTheme,
  username,
  role,
  activeBenchLabel,
  activeBenchStatus,
  activeRuntimeName,
  isGuestSession,
  guestOwnerLabel,
  onReturnOwnBench,
  benches = [],
  onSelectBench,
  onShareBench,
  storageSummary,
  swarmBadgeCount = 0,
  benchesBadgeCount = 0,
  adminBadgeCount = 0,
  signedOut,
  signedOutError = null,
  signedOutMessage = "Your Anvil Bench session has ended. Your identity provider session may still be active on this browser.",
  signingIn = false,
  onSignOut,
  onSignInAgain,
  originHost = "bench.example.test",
  toasts = [],
  children,
}: ShellProps) {
  const [railCollapsed, setRailCollapsed] = useState(false);
  const [mobileNavOpen, setMobileNavOpen] = useState(false);
  const [isMobileViewport, setIsMobileViewport] = useState<boolean>(() => {
    if (
      typeof window === "undefined" ||
      typeof window.matchMedia !== "function"
    ) {
      return false;
    }
    return window.matchMedia("(max-width: 768px)").matches;
  });
  const [identityMenuOpen, setIdentityMenuOpen] = useState(false);
  const [paletteOpen, setPaletteOpen] = useState(false);
  const [paletteQuery, setPaletteQuery] = useState("");
  const [paletteIndex, setPaletteIndex] = useState(0);

  const dialogRef = useRef<HTMLDialogElement | null>(null);
  const paletteInputRef = useRef<HTMLInputElement | null>(null);
  const switcherBtnRef = useRef<HTMLButtonElement | null>(null);
  const mobileNavBtnRef = useRef<HTMLButtonElement | null>(null);
  const navRailRef = useRef<HTMLElement | null>(null);
  const identityWrapRef = useRef<HTMLDivElement | null>(null);
  const identityTriggerRef = useRef<HTMLButtonElement | null>(null);
  const identityMenuRef = useRef<HTMLDivElement | null>(null);
  const pendingIdentityFocusRef = useRef<"first" | "last" | null>(null);
  const mainRef = useRef<HTMLElement | null>(null);
  const paletteTitleId = useId();
  const paletteListboxId = useId();
  const signedOutTitleId = useId();

  const isDark = theme === "dark";
  const railInert = isMobileViewport && !mobileNavOpen;
  const visibleNav = useMemo(
    () => WORKSPACE_NAV.filter((item) => !item.adminOnly || role === "admin"),
    [role]
  );

  // Track mobile viewport breakpoint so off-screen #nav-rail is inert when closed
  useEffect(() => {
    if (
      typeof window === "undefined" ||
      typeof window.matchMedia !== "function"
    ) {
      return;
    }
    const mql = window.matchMedia("(max-width: 768px)");
    const syncViewport = () => {
      setIsMobileViewport(mql.matches);
      if (!mql.matches) {
        setMobileNavOpen(false);
      }
    };
    syncViewport();
    if (typeof mql.addEventListener === "function") {
      mql.addEventListener("change", syncViewport);
      return () => mql.removeEventListener("change", syncViewport);
    }
    mql.addListener(syncViewport);
    return () => mql.removeListener(syncViewport);
  }, []);

  // Synchronize DOM inert attribute & property on #nav-rail when off-screen on mobile
  useEffect(() => {
    const rail = navRailRef.current;
    if (!rail) return;
    if (railInert) {
      rail.setAttribute("inert", "");
      (rail as HTMLElement & { inert?: boolean }).inert = true;
    } else {
      rail.removeAttribute("inert");
      (rail as HTMLElement & { inert?: boolean }).inert = false;
    }
  }, [railInert]);

  const openPalette = () => {
    setPaletteQuery("");
    setPaletteIndex(0);
    setPaletteOpen(true);
    setIdentityMenuOpen(false);
  };

  const closePalette = (restoreFocus = false) => {
    setPaletteOpen(false);
    if (restoreFocus) {
      switcherBtnRef.current?.focus();
    }
  };

  const closeIdentityMenu = (restoreFocus = false) => {
    setIdentityMenuOpen(false);
    if (restoreFocus) {
      identityTriggerRef.current?.focus();
    }
  };

  // Sync <dialog> element open/modal state (safe in both real browsers and jsdom)
  useEffect(() => {
    const dlg = dialogRef.current;
    if (!dlg) return;

    if (paletteOpen) {
      if (!dlg.open) {
        if (typeof dlg.showModal === "function") {
          dlg.showModal();
        } else {
          dlg.setAttribute("open", "");
        }
      }
      paletteInputRef.current?.focus();
    } else if (dlg.open) {
      if (typeof dlg.close === "function") {
        dlg.close();
      } else {
        dlg.removeAttribute("open");
      }
    }
  }, [paletteOpen]);

  // Move focus into #identity-menu items when opened
  useEffect(() => {
    if (!identityMenuOpen) return;
    const menu = identityMenuRef.current;
    if (!menu) return;
    const items = Array.from(
      menu.querySelectorAll<HTMLButtonElement>('[role="menuitem"]:not(:disabled)')
    );
    if (items.length === 0) return;
    const target =
      pendingIdentityFocusRef.current === "last"
        ? items[items.length - 1]
        : items[0];
    pendingIdentityFocusRef.current = null;
    target?.focus();
  }, [identityMenuOpen]);

  // Global Cmd+K / Ctrl+K shortcut and Escape for identity menu / mobile drawer
  useEffect(() => {
    const onKeyDown = (event: KeyboardEvent) => {
      if (signedOut) return;
      if (
        (event.metaKey || event.ctrlKey) &&
        event.key.toLowerCase() === "k"
      ) {
        event.preventDefault();
        if (paletteOpen) {
          closePalette(true);
        } else {
          openPalette();
        }
      } else if (event.key === "Escape") {
        if (identityMenuOpen) {
          event.preventDefault();
          closeIdentityMenu(true);
        } else if (mobileNavOpen) {
          event.preventDefault();
          setMobileNavOpen(false);
          mobileNavBtnRef.current?.focus();
        }
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [signedOut, paletteOpen, identityMenuOpen, mobileNavOpen]);

  // Close identity menu on outside pointer click
  useEffect(() => {
    if (!identityMenuOpen) return;
    const onPointerDown = (event: MouseEvent) => {
      if (
        identityWrapRef.current &&
        !identityWrapRef.current.contains(event.target as Node)
      ) {
        setIdentityMenuOpen(false);
      }
    };
    document.addEventListener("mousedown", onPointerDown);
    return () => document.removeEventListener("mousedown", onPointerDown);
  }, [identityMenuOpen]);

  const navigate = (next: WorkspaceId) => {
    onWorkspaceChange(next);
    setMobileNavOpen(false);
    setIdentityMenuOpen(false);
    mainRef.current?.focus({ preventScroll: true });
  };

  const paletteEntries = useMemo<PaletteEntry[]>(() => {
    const entries: PaletteEntry[] = [];

    for (const bench of benches) {
      entries.push({
        id: `bench:${bench.sandboxId}`,
        title: `${bench.ownerLabel} · ${bench.label}`,
        meta: `${bench.status}${bench.runtimeName ? ` · ${bench.runtimeName}` : ""}`,
        keywords:
          `${bench.ownerLabel} ${bench.label} ${bench.status} ${bench.runtimeName ?? ""}`.toLowerCase(),
        onSelect: () => {
          closePalette();
          if (!onSelectBench) {
            navigate("active");
            return;
          }
          void Promise.resolve(onSelectBench(bench.sandboxId))
            .then((result) => {
              if (result === true) {
                navigate("active");
              }
            })
            .catch(() => {
              // Caller surfaces the error; keep current workspace active.
            });
        },
      });
    }

    for (const item of visibleNav) {
      entries.push({
        id: `ws:${item.id}`,
        title: item.label,
        meta: workspace === item.id ? "Current workspace" : "Jump to workspace",
        keywords: `${item.label} ${item.id} workspace`.toLowerCase(),
        onSelect: () => {
          closePalette();
          navigate(item.id);
        },
      });
    }

    entries.push({
      id: "action:theme",
      title: isDark
        ? "Switch to Vellum Drafting (light)"
        : "Switch to Blueprint Night (dark)",
      meta: "Appearance",
      keywords: "theme dark light night vellum blueprint appearance",
      onSelect: () => {
        closePalette();
        onToggleTheme();
      },
    });

    if (onShareBench) {
      entries.push({
        id: "action:share",
        title: "Share active bench invite link",
        meta: "Collaboration",
        keywords: "share invite link collaborator bench",
        onSelect: () => {
          closePalette();
          onShareBench();
        },
      });
    }

    entries.push({
      id: "action:signout",
      title: "Sign out of Anvil Bench",
      meta: "Session",
      keywords: "sign out logout session",
      onSelect: () => {
        closePalette();
        onSignOut();
      },
    });

    const trimmed = paletteQuery.trim().toLowerCase();
    if (!trimmed) return entries;
    return entries.filter(
      (entry) =>
        entry.title.toLowerCase().includes(trimmed) ||
        entry.meta.toLowerCase().includes(trimmed) ||
        entry.keywords.includes(trimmed)
    );
  }, [
    benches,
    visibleNav,
    workspace,
    isDark,
    onToggleTheme,
    onShareBench,
    onSignOut,
    onSelectBench,
    paletteQuery,
  ]);

  const activePaletteIndex =
    paletteEntries.length > 0
      ? Math.min(Math.max(paletteIndex, 0), paletteEntries.length - 1)
      : -1;
  const getPaletteOptionId = (index: number) =>
    `${paletteListboxId}-option-${index}`;
  const activePaletteOptionId =
    paletteOpen && activePaletteIndex >= 0
      ? getPaletteOptionId(activePaletteIndex)
      : undefined;

  const handlePaletteKeyDown = (event: ReactKeyboardEvent<HTMLInputElement>) => {
    if (event.key === "Escape") {
      event.preventDefault();
      event.stopPropagation();
      closePalette(true);
      return;
    }
    if (paletteEntries.length === 0) return;
    if (event.key === "ArrowDown") {
      event.preventDefault();
      setPaletteIndex((prev) => (prev + 1) % paletteEntries.length);
    } else if (event.key === "ArrowUp") {
      event.preventDefault();
      setPaletteIndex(
        (prev) => (prev - 1 + paletteEntries.length) % paletteEntries.length
      );
    } else if (event.key === "Home") {
      event.preventDefault();
      setPaletteIndex(0);
    } else if (event.key === "End") {
      event.preventDefault();
      setPaletteIndex(paletteEntries.length - 1);
    } else if (event.key === "Enter") {
      event.preventDefault();
      const chosen = paletteEntries[activePaletteIndex] ?? paletteEntries[0];
      chosen?.onSelect();
    }
  };

  const handleIdentityTriggerKeyDown = (
    event: ReactKeyboardEvent<HTMLButtonElement>
  ) => {
    if (event.key === "ArrowDown") {
      event.preventDefault();
      pendingIdentityFocusRef.current = "first";
      setIdentityMenuOpen(true);
    } else if (event.key === "ArrowUp") {
      event.preventDefault();
      pendingIdentityFocusRef.current = "last";
      setIdentityMenuOpen(true);
    } else if (event.key === "Escape" && identityMenuOpen) {
      event.preventDefault();
      event.stopPropagation();
      closeIdentityMenu(true);
    }
  };

  const handleIdentityMenuKeyDown = (
    event: ReactKeyboardEvent<HTMLDivElement>
  ) => {
    const menu = identityMenuRef.current;
    if (!menu) return;
    const items = Array.from(
      menu.querySelectorAll<HTMLButtonElement>('[role="menuitem"]:not(:disabled)')
    );
    if (event.key === "Escape") {
      event.preventDefault();
      event.stopPropagation();
      closeIdentityMenu(true);
      return;
    }
    if (event.key === "Tab") {
      closeIdentityMenu(false);
      return;
    }
    if (items.length === 0) return;
    const activeEl = document.activeElement as HTMLButtonElement | null;
    const currentIndex = activeEl ? items.indexOf(activeEl) : -1;

    if (event.key === "ArrowDown") {
      event.preventDefault();
      const nextIndex = currentIndex >= 0 ? (currentIndex + 1) % items.length : 0;
      items[nextIndex]?.focus();
    } else if (event.key === "ArrowUp") {
      event.preventDefault();
      const prevIndex =
        currentIndex >= 0
          ? (currentIndex - 1 + items.length) % items.length
          : items.length - 1;
      items[prevIndex]?.focus();
    } else if (event.key === "Home") {
      event.preventDefault();
      items[0]?.focus();
    } else if (event.key === "End") {
      event.preventDefault();
      items[items.length - 1]?.focus();
    }
  };

  if (signedOut) {
    return (
      <div className="signed-out-overlay" data-testid="signed-out-screen">
        <section
          className="signed-out-card"
          aria-labelledby={signedOutTitleId}
        >
          <div className="signed-out-brand">
            <span className="brand-mark" aria-hidden="true">
              AB
            </span>
            <span>Anvil Bench</span>
          </div>
          <h1 id={signedOutTitleId}>You are signed out</h1>
          <p>{signedOutMessage}</p>
          {signedOutError && (
            <div className="inline-alert error" role="alert">
              {signedOutError}
            </div>
          )}
          <div>
            <button
              type="button"
              className="btn btn-primary btn-lg"
              disabled={signingIn}
              aria-busy={signingIn}
              onClick={onSignInAgain}
            >
              {signingIn ? "Checking session…" : "Sign in again"}
            </button>
          </div>
          <p className="signed-out-meta">{originHost}</p>
        </section>
      </div>
    );
  }

  const shellClass = [
    "shell",
    railCollapsed ? "rail-collapsed" : "",
    mobileNavOpen ? "mobile-nav-open" : "",
  ]
    .filter(Boolean)
    .join(" ");

  const workspaceItems = visibleNav.filter((item) => !item.adminOnly);
  const adminItems = visibleNav.filter((item) => item.adminOnly);

  return (
    <>
      <a className="skip-link" href="#workspace-main">
        Skip to workspace
      </a>

      <div className={shellClass} data-testid="app-shell">
        <header className="topbar" role="banner">
          <div className="topbar-left">
            <button
              ref={mobileNavBtnRef}
              type="button"
              className="icon-btn mobile-only"
              aria-label={
                mobileNavOpen
                  ? "Close navigation menu"
                  : "Open navigation menu"
              }
              aria-expanded={mobileNavOpen}
              aria-controls="nav-rail"
              onClick={() => setMobileNavOpen((prev) => !prev)}
            >
              <svg
                width="18"
                height="18"
                viewBox="0 0 24 24"
                fill="none"
                stroke="currentColor"
                strokeWidth="2"
                aria-hidden="true"
              >
                <path d="M3 6h18M3 12h18M3 18h18" />
              </svg>
            </button>

            <button
              type="button"
              className="icon-btn desktop-only"
              aria-label={
                railCollapsed
                  ? "Expand navigation rail"
                  : "Collapse navigation rail"
              }
              aria-expanded={!railCollapsed}
              aria-controls="nav-rail"
              onClick={() => setRailCollapsed((prev) => !prev)}
            >
              <svg
                width="16"
                height="16"
                viewBox="0 0 24 24"
                fill="none"
                stroke="currentColor"
                strokeWidth="2"
                aria-hidden="true"
              >
                <rect x="3" y="4" width="18" height="16" />
                <path d="M9 4v16" />
              </svg>
            </button>

            <a
              href="#active"
              className="brand"
              onClick={(event) => {
                event.preventDefault();
                navigate("active");
              }}
            >
              <span className="brand-mark" aria-hidden="true">
                AB
              </span>
              <span className="brand-name">Anvil Bench</span>
            </a>
          </div>

          <div className="topbar-center">
            <button
              ref={switcherBtnRef}
              type="button"
              className="switcher"
              aria-haspopup="dialog"
              aria-controls="dlg-palette"
              aria-label="Switch bench or run command (Command K)"
              onClick={openPalette}
            >
              <span
                className={statusDotClass(activeBenchStatus)}
                aria-hidden="true"
              />
              <span className="switcher-owner">{activeBenchLabel}</span>
              <span className="switcher-meta">
                · {activeBenchStatus} · {activeRuntimeName}
              </span>
              <kbd className="kbd desktop-only">⌘K</kbd>
            </button>
          </div>

          <div className="topbar-right">
            {onShareBench && (
              <button
                type="button"
                className="top-btn desktop-sm-hide"
                onClick={onShareBench}
              >
                Share bench
              </button>
            )}

            <button
              type="button"
              className="top-btn"
              aria-pressed={isDark}
              aria-label={
                isDark
                  ? "Switch to Vellum Drafting daylight theme"
                  : "Switch to Blueprint Night theme"
              }
              onClick={onToggleTheme}
            >
              <span>{isDark ? "Vellum" : "Night"}</span>
            </button>

            <div className="identity-wrap" ref={identityWrapRef}>
              <button
                ref={identityTriggerRef}
                type="button"
                className="top-btn"
                aria-expanded={identityMenuOpen}
                aria-haspopup="menu"
                aria-controls="identity-menu"
                onClick={() => {
                  pendingIdentityFocusRef.current = "first";
                  setIdentityMenuOpen((prev) => !prev);
                }}
                onKeyDown={handleIdentityTriggerKeyDown}
              >
                <span
                  className={
                    role === "admin" ? "role-chip" : "role-chip member"
                  }
                >
                  {role === "admin"
                    ? "Admin"
                    : role === "member"
                      ? "Member"
                      : "Session"}
                </span>
                <span className="desktop-sm-hide">
                  {username ? `@${username}` : "Connecting…"}
                </span>
              </button>

              {identityMenuOpen && (
                <div
                  id="identity-menu"
                  ref={identityMenuRef}
                  className="popover-menu"
                  role="menu"
                  aria-label="Account menu"
                  onKeyDown={handleIdentityMenuKeyDown}
                >
                  <div className="menu-header">
                    <strong>{username ? `@${username}` : "Unverified session"}</strong>
                    <span className="mono-muted">
                      {role === "admin"
                        ? "Operator"
                        : role === "member"
                          ? "Member"
                          : "Pending"}{" "}
                      · {originHost}
                    </span>
                  </div>
                  <button
                    type="button"
                    role="menuitem"
                    tabIndex={-1}
                    className="menu-item"
                    onClick={() => navigate("capabilities")}
                  >
                    <span>Capabilities &amp; Keys</span>
                  </button>
                  <button
                    type="button"
                    role="menuitem"
                    tabIndex={-1}
                    className="menu-item"
                    onClick={() => navigate("benches")}
                  >
                    <span>Benches &amp; Invites</span>
                  </button>
                  <hr className="menu-sep" />
                  <button
                    type="button"
                    role="menuitem"
                    tabIndex={-1}
                    className="menu-item danger-text"
                    onClick={() => {
                      setIdentityMenuOpen(false);
                      onSignOut();
                    }}
                  >
                    <span>Sign out of Anvil Bench</span>
                  </button>
                </div>
              )}
            </div>
          </div>
        </header>

        {isGuestSession && (
          <div
            className="guest-banner"
            role="status"
            aria-live="polite"
            data-testid="guest-banner"
          >
            <div className="guest-banner-copy">
              <span className="stamp stamp-amber">Guest Session</span>
              <span>
                Viewing{" "}
                <strong>{guestOwnerLabel ?? activeBenchLabel}&apos;s</strong>{" "}
                bench · Isolated collaborator access
              </span>
            </div>
            {onReturnOwnBench && (
              <button
                type="button"
                className="btn btn-sm"
                onClick={onReturnOwnBench}
              >
                Return to my bench
              </button>
            )}
          </div>
        )}

        {mobileNavOpen && (
          <div
            className="rail-backdrop"
            aria-hidden="true"
            onClick={() => setMobileNavOpen(false)}
          />
        )}

        <aside
          id="nav-rail"
          ref={navRailRef}
          className="rail"
          aria-label="Primary navigation"
          aria-hidden={railInert || undefined}
          inert={railInert ? true : undefined}
        >
          <div className="rail-scroll">
            <div className="nav-group">
              <div className="nav-section-label">Workspace</div>
              {workspaceItems.map((item) => {
                const isActive = workspace === item.id;
                return (
                  <button
                    key={item.id}
                    type="button"
                    className={`nav-item${isActive ? " active" : ""}`}
                    aria-label={item.label}
                    title={railCollapsed ? item.label : undefined}
                    aria-current={isActive ? "page" : undefined}
                    onClick={() => navigate(item.id)}
                  >
                    <span className="nav-icon">
                      <NavIcon id={item.id} />
                    </span>
                    <span className="nav-text">{item.label}</span>
                    {item.id === "active" && (
                      <span className="nav-dot" aria-hidden="true" />
                    )}
                    {item.id === "swarm" && swarmBadgeCount > 0 && (
                      <span className="nav-badge tabular">
                        {swarmBadgeCount}
                      </span>
                    )}
                    {item.id === "benches" && benchesBadgeCount > 0 && (
                      <span className="nav-badge tabular">
                        {benchesBadgeCount}
                      </span>
                    )}
                  </button>
                );
              })}
            </div>

            {adminItems.length > 0 && (
              <div className="nav-group">
                <div className="nav-section-label">Administration</div>
                {adminItems.map((item) => {
                  const isActive = workspace === item.id;
                  return (
                    <button
                      key={item.id}
                      type="button"
                      className={`nav-item${isActive ? " active" : ""}`}
                      aria-label={item.label}
                      title={railCollapsed ? item.label : undefined}
                      aria-current={isActive ? "page" : undefined}
                      onClick={() => navigate(item.id)}
                    >
                      <span className="nav-icon">
                        <NavIcon id={item.id} />
                      </span>
                      <span className="nav-text">{item.label}</span>
                      {adminBadgeCount > 0 && (
                        <span className="nav-badge tabular">
                          {adminBadgeCount}
                        </span>
                      )}
                    </button>
                  );
                })}
              </div>
            )}
          </div>

          {storageSummary && (
            <div className="rail-footer">
              <div className="rail-stat">
                <span>VOLUME</span>
                <span className="tabular">
                  {storageSummary.usedGiB} / {storageSummary.limitGiB} GiB
                </span>
              </div>
              <div className="rail-stat">
                <span>INODES</span>
                <span className="tabular">
                  {storageSummary.usedInodes} / {storageSummary.limitInodes}
                </span>
              </div>
            </div>
          )}
        </aside>

        <main
          id="workspace-main"
          ref={mainRef}
          className="main"
          tabIndex={-1}
        >
          <div className="workspace" data-workspace={workspace}>
            {children}
          </div>
        </main>

        <nav
          className="mobile-bottom-nav mobile-only"
          aria-label="Workspace shortcuts"
        >
          {visibleNav.map((item) => {
            const isActive = workspace === item.id;
            return (
              <button
                key={item.id}
                type="button"
                className={`mob-tab${isActive ? " active" : ""}`}
                aria-current={isActive ? "page" : undefined}
                onClick={() => navigate(item.id)}
              >
                {item.mobileLabel}
              </button>
            );
          })}
        </nav>
      </div>

      <div
        className="toast-region"
        role="status"
        aria-live="polite"
        aria-atomic="true"
      >
        {toasts.map((item) => (
          <div
            key={item.id}
            className={`toast${item.kind === "warn" ? " warn" : item.kind === "error" ? " error" : ""}`}
          >
            {item.message}
          </div>
        ))}
      </div>

      <dialog
        id="dlg-palette"
        ref={dialogRef}
        className="dialog dialog-md"
        aria-labelledby={paletteTitleId}
        onCancel={(event) => {
          event.preventDefault();
          closePalette(true);
        }}
      >
        <div className="dialog-shell">
          <div className="dialog-head">
            <h2 id={paletteTitleId}>Switch Bench or Jump</h2>
            <button
              type="button"
              className="btn btn-sm"
              aria-label="Close switcher"
              onClick={() => closePalette(true)}
            >
              Esc
            </button>
          </div>
          <div className="palette-search-wrap">
            <label htmlFor="palette-input" className="sr-only">
              Filter benches, workspaces, and commands
            </label>
            <input
              id="palette-input"
              ref={paletteInputRef}
              type="search"
              role="combobox"
              aria-autocomplete="list"
              aria-expanded={paletteOpen}
              aria-controls={paletteListboxId}
              aria-activedescendant={activePaletteOptionId}
              className="input"
              placeholder="Search @bench, workspace, or action…"
              autoComplete="off"
              value={paletteQuery}
              onChange={(event) => {
                setPaletteQuery(event.target.value);
                setPaletteIndex(0);
              }}
              onKeyDown={handlePaletteKeyDown}
            />
          </div>
          <div
            id={paletteListboxId}
            className="palette-list"
            role="listbox"
            aria-label="Available benches and commands"
          >
            {paletteEntries.length === 0 ? (
              <div className="palette-empty">
                No benches or commands match &ldquo;{paletteQuery}&rdquo;.
              </div>
            ) : (
              paletteEntries.map((entry, index) => (
                <button
                  key={entry.id}
                  id={getPaletteOptionId(index)}
                  type="button"
                  role="option"
                  tabIndex={-1}
                  aria-selected={index === activePaletteIndex}
                  className="palette-item"
                  onMouseEnter={() => setPaletteIndex(index)}
                  onClick={entry.onSelect}
                >
                  <span>{entry.title}</span>
                  <span className="mono-muted">{entry.meta}</span>
                </button>
              ))
            )}
          </div>
        </div>
      </dialog>
    </>
  );
}
