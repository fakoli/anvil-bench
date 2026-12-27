import { useEffect, useRef, useState } from "react";
import { createPortal } from "react-dom";
import { AnvilApiClient, ApiError } from "../api";
import { Icon } from "./Icon";

export function DirectoryPicker({ api, value, onSelect, disabled }: {
  api: AnvilApiClient;
  value?: string;
  onSelect: (parent: string) => void;
  disabled: boolean;
}) {
  const dialog = useRef<HTMLDialogElement>(null);
  const [listing, setListing] = useState<{ directory: string; folders: string[] }>();
  const [busy, setBusy] = useState(false);
  const [creating, setCreating] = useState(false);
  const [error, setError] = useState("");
  const pending = useRef<AbortController | null>(null);
  useEffect(() => () => pending.current?.abort(), [api]);

  async function browse(directory: string, name?: string) {
    pending.current?.abort();
    const request = new AbortController();
    pending.current = request;
    setBusy(true);
    setError("");
    try {
      const next = await api.workspaceFolders(directory, name, request.signal);
      if (request.signal.aborted) return;
      setListing(next);
      setCreating(false);
    } catch (err) {
      if (!request.signal.aborted)
        setError(err instanceof ApiError ? err.userMessage : "Couldn’t open this folder.");
    } finally {
      if (!request.signal.aborted) setBusy(false);
    }
  }

  const directory = listing?.directory ?? "/";
  const parts = directory.split("/").filter(Boolean);
  return (
    <div className="directory-picker">
      <span>Working directory</span>
      <button className="btn directory-browse" type="button" disabled={disabled} onClick={() => {
        setCreating(false);
        setListing(undefined);
        dialog.current?.showModal();
        void browse(value ?? "/");
      }}>
        <Icon name="folder" /><span>{value ? "Workspace" + value : "Channel default"}</span>
        <strong>Browse…</strong>
      </button>
      {createPortal(
        <dialog className="dialog dialog-sm" ref={dialog} aria-label="Choose working directory"
          onClose={event => { event.stopPropagation(); pending.current?.abort(); }}>
          <div className="dialog-shell">
            <div className="dialog-head">
              <h2>Choose working directory</h2>
              <button type="button" className="btn btn-sm" disabled={busy || creating || !listing}
                onClick={() => { setCreating(true); setError(""); }}>+ New folder</button>
            </div>
            <div className="dialog-body">
              <nav className="directory-path" aria-label="Folder path">
                {["Workspace", ...parts].map((name, i) => (
                  <span key={i}>
                    {i > 0 && " / "}
                    <button type="button" disabled={busy || (i === parts.length && !!listing)}
                      onClick={() => { setCreating(false); void browse("/" + parts.slice(0, i).join("/")); }}>
                      {name}
                    </button>
                  </span>
                ))}
              </nav>
              {creating && (
                <form className="directory-create" onSubmit={event => {
                  event.preventDefault();
                  event.stopPropagation();
                  const name = String(new FormData(event.currentTarget).get("name") ?? "").trim();
                  if (name && !busy) void browse(directory, name);
                }}>
                  <input className="input" name="name" required autoFocus maxLength={64} aria-label="New folder name"
                    placeholder="Folder name" pattern="[a-zA-Z0-9][a-zA-Z0-9._ \-]*" />
                  <button className="btn btn-sm" disabled={busy}>Create folder</button>
                  <button type="button" className="btn btn-sm" aria-label="Cancel new folder" disabled={busy}
                    onClick={() => { setCreating(false); setError(""); }}><Icon name="close" /></button>
                </form>
              )}
              {error && <div role="alert" className="inline-alert">{error}</div>}
              <div className="directory-list" aria-busy={busy}>
                {busy ? <span role="status">Opening folder…</span> :
                  listing?.folders.map(name => (
                    <button type="button" key={name} disabled={creating}
                      onClick={() => void browse((directory === "/" ? "" : directory) + "/" + name)}>
                      <Icon name="folder" /><span>{name}</span><Icon name="arrow" />
                    </button>
                  ))}
                {!busy && listing && !listing.folders.length && <span>No subfolders</span>}
              </div>
              <span className="hint">Bench will create a folder for the channel here.</span>
            </div>
            <div className="dialog-foot">
              <button type="button" className="btn" onClick={() => dialog.current?.close()}>Cancel</button>
              <button type="button" className="btn btn-primary" disabled={!listing || busy || creating}
                onClick={() => { onSelect(directory); dialog.current?.close(); }}>Use this folder</button>
            </div>
          </div>
        </dialog>, document.body)}
    </div>
  );
}
