import { useEffect, useRef, useState } from "react";
import type { WorkspaceSlotContext } from "../App";
import { ApiError, type ChannelInvite } from "../api";

const permissions = {
  read: "Read only",
  post: "Read and post",
  agents: "Read, post and bring agents",
};

export function accessLabel(grant: ChannelInvite) {
  const expiry = grant.until_revoked ? "Until revoked" : "Until " + new Date(grant.expires_at).toLocaleString();
  return permissions[grant.channel_access ?? "agents"] + " · " + expiry;
}

export function ChannelAccess({ context, channel, grants, initial, close }: {
  context: WorkspaceSlotContext;
  channel: string;
  grants: ChannelInvite[];
  initial?: ChannelInvite;
  close: () => void;
}) {
  const dialog = useRef<HTMLDialogElement>(null);
  const [names, setNames] = useState<string[]>([]);
  const [editing, setEditing] = useState(initial);
  const [duration, setDuration] = useState(initial ? "keep" : "86400");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const { session, api } = context;
  useEffect(() => {
    const element = dialog.current!;
    if (!element.open) {
      if (element.showModal) element.showModal();
      else element.setAttribute("open", "");
    }
  }, []);
  useEffect(() => {
    if (session?.role !== "admin") return;
    const controller = new AbortController();
    api.listAdminUsers(controller.signal).then(({ users }) => {
      if (!controller.signal.aborted) setNames(users.filter(user =>
        !user.disabled && user.grants.some(grant => ["bench","bench:member","bench:admin"].includes(grant)) && user.username !== session.username
      ).map(user => user.username).sort());
    }).catch(() => {
      if (!controller.signal.aborted) setError("Member search unavailable. Enter a registered username.");
    });
    return () => controller.abort();
  }, [api, session?.role, session?.username]);

  function edit(grant?: ChannelInvite) {
    setEditing(grant);
    setDuration(grant ? "keep" : "86400");
    setError("");
  }
  async function update(request: Promise<unknown>, form?: HTMLFormElement) {
    setBusy(true);
    setError("");
    try {
      await request;
      await context.refreshBench();
      form?.reset();
      edit();
    } catch (err) {
      setError(err instanceof ApiError ? err.userMessage : "Couldn’t update this invitation.");
    } finally {
      setBusy(false);
    }
  }
  return <dialog className="dialog dialog-sm" ref={dialog} aria-label="Invite to channel" onCancel={close}>
    <form key={editing?.invite_id ?? "new"} className="dialog-shell" onSubmit={event => {
      event.preventDefault();
      if (busy) return;
      const form = event.currentTarget;
      const values = new FormData(form);
      const recipient = String(values.get("recipient")).trim().replace(/^@/, "");
      const existing = grants.find(item => item.recipient === recipient);
      if (editing && existing?.invite_id !== editing.invite_id) {
        setError("This invitation has ended. Close the dialog to start a new one.");
        return;
      }
      if (!editing && existing) { edit(existing); return; }
      const custom = new Date(String(values.get("date")));
      if (duration === "custom" && !(custom.getTime() > Date.now())) {
        setError("Choose a date and time in the future.");
        return;
      }
      const expiry = duration === "keep" && editing ? { channel_expiry: editing.until_revoked ? "never" : editing.expires_at }
        : duration === "custom" ? { channel_expiry: custom.toISOString() }
        : duration === "never" ? { channel_expiry: "never" } : { ttl_seconds: Number(duration) };
      void update(api.createInvite({ channel_id: channel, recipient, ...expiry,
        channel_access: values.get("access") as keyof typeof permissions }), form);
    }}>
      <div className="dialog-head"><h2>{editing ? "Edit access to " : "Invite to "}#{channel}</h2></div>
      <div className="dialog-body project-form">
        <label>Registered username<input className="input" name="recipient" required maxLength={64}
          readOnly={!!editing} defaultValue={editing?.recipient} autoComplete="off"
          list={names.length ? "eligible-members" : undefined} placeholder={names.length ? "Search members" : "bob"} /></label>
        {names.length > 0 && <datalist id="eligible-members">{names.map(name => <option key={name} value={name}/>)}</datalist>}
        <label>Permissions<select className="input" name="access" defaultValue={editing?.channel_access ?? "agents"}>
          {Object.entries(permissions).map(([value, label]) => <option key={value} value={value}>{label}</option>)}
        </select></label>
        <label>Access duration<select name="duration" className="input" value={duration} onChange={e => setDuration(e.target.value)}>
          {editing && <option value="keep">Keep current expiry</option>}
          <option value="3600">One hour</option><option value="86400">One day</option><option value="604800">One week</option>
          <option value="2592000">30 days</option><option value="custom">Choose date and time</option><option value="never">Until revoked</option>
        </select></label>
        {duration === "custom" && <label>Expires at (local time)<input name="date" type="datetime-local" className="input" required /></label>}
        <p className="hint">Includes channel history. Your desktop and other channels stay private.</p>
        {editing && editing.channel_access === "agents" && <p className="hint">Removing agent access archives this member’s agents here.</p>}
        {grants.map(grant => <div key={grant.invite_id} className="channel-file">
          <span>@{grant.recipient}<br/>{accessLabel(grant)}</span>
          <button type="button" className="btn btn-sm" disabled={busy} aria-label={"Edit access for @" + grant.recipient} onClick={() => edit(grant)}>Edit</button>
          <button type="button" className="btn btn-sm" disabled={busy} onClick={() => void update(api.revokeInvite(grant.invite_id))}>Revoke</button>
        </div>)}
        {error && <p role="alert">{error}</p>}
      </div>
      <div className="dialog-foot">
        <button type="button" className="btn" onClick={close}>Close</button>
        <button className="btn btn-primary" disabled={busy}>{editing ? "Save access" : "Grant channel access"}</button>
      </div>
    </form>
  </dialog>;
}
