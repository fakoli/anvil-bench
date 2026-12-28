const paths = {
  folder: "M2 6a2 2 0 0 1 2-2h5l2 3h9a2 2 0 0 1 2 2v9a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2z",
  active: "M3 4h18v16H3z M7 9l3 3-3 3m6 0h4",
  swarm: "M5 3h14q2 0 2 2v10q0 2-2 2H9l-6 5V5q0-2 2-2zM7 8h10M7 12h7",
  people: "M2 20v-2a5 5 0 0 1 5-5h4a5 5 0 0 1 5 5v2M5 7a4 4 0 1 0 8 0 4 4 0 0 0-8 0M17 4a3.5 3.5 0 0 1 0 7m1 3q4 0 4 5v1",
  project: "M5 3h14v18H5zM9 8h6M9 12h6M9 16h3",
  benches: "M3 3h7v7H3zM14 3h7v7h-7zM3 14h7v7H3zM14 14h7v7h-7z",
  capabilities: "M9.5 11a6 6 0 1 1 3.5 3.5L10.5 17H8v3H3v-3zM16 8h.1",
  health: "M2 12h5l3-8 4 16 3-8h5",
  admin: "M12 2l8 4v6q0 6-8 10-8-4-8-10V6zM9 12l2 2 4-4",
  menu: "M3 6h18M3 12h18M3 18h18",
  sidebar: "M3 4h18v16H3zM9 4v16",
  drawer: "M3 4h18v16H3zM15 4v16",
  down: "M6 9l6 6 6-6",
  share: "M4 13v7h16v-7M12 15V3M7 8l5-5 5 5",
  moon: "M20.5 14A9 9 0 0 1 10 3.5 9 9 0 1 0 20.5 14Z",
  sun: "M7 12a5 5 0 1 0 10 0 5 5 0 1 0-10 0M12 2v2m0 16v2M2 12h2m16 0h2M5 5l1 1m12 12 1 1M5 19l1-1M18 6l1-1",
  refresh: "M20 4v6h-6M4 20v-6h6M20 10a8.2 8.2 0 0 0-15-3M4 14a8.2 8.2 0 0 0 15 3",
  close: "M6 6l12 12M18 6L6 18",
  arrow: "M5 12h14m-6-6 6 6-6 6",
  download: "M4 16v4h16v-4M12 3v12m-5-5 5 5 5-5",
  pause: "M8 5v14m8-14v14",
  play: "M6 4l13 8-13 8z",
  archive: "M3 4h18v4H3zM5 8v12h14V8m-9 4h4",
  gear: "M10 2h4l.6 2.4 2.2 1.3 2.4-.6 2 3.5-1.8 1.8v3.2l1.8 1.8-2 3.5-2.4-.6-2.2 1.3L14 22h-4l-.6-2.4-2.2-1.3-2.4.6-2-3.5 1.8-1.8v-3.2L2.8 8.6l2-3.5 2.4.6 2.2-1.3zM8.5 12a3.5 3.5 0 1 0 7 0 3.5 3.5 0 0 0-7 0",
  transcript: "M3 4h18v13H9l-6 4zM8 9h8m-8 4h5",
  send: "M3 3l19 9-19 9 3-9zM6 12h15",
  link: "M10 14l4-4M9 8l4-4a5 5 0 0 1 7 7l-4 4M15 16l-4 4a5 5 0 0 1-7-7l4-4",
  copy: "M8 8h12v13H8zM4 16V3h12",
  edit: "M4 16L17 3l4 4L8 20l-5 1zM14 6l4 4",
};

export function Icon({ name }: { name: keyof typeof paths }) {
  return (
    <svg width="18" height="18" viewBox="0 0 24 24" fill="none" aria-hidden="true"
      stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round">
      <path d={paths[name]} />
    </svg>
  );
}

export function RefreshButton({ loading, onRefresh }: {
  loading: boolean;
  onRefresh: () => void;
}) {
  const label = loading ? "Refreshing…" : "Refresh";
  return (
    <button
      type="button"
      className="btn btn-icon"
      aria-label={label}
      title={label}
      onClick={() => onRefresh()}
      disabled={loading}
      aria-busy={loading}
    >
      <Icon name="refresh" />
    </button>
  );
}
