import { Icon, RefreshButton } from "../components/Icon";
import {
  Fragment,
  useCallback,
  useEffect,
  useId,
  useMemo,
  useRef,
  useState,
  type FormEvent,
} from "react";
import {
  ApiError,
  type AdminUser,
  type CreateUserRequest,
  type UpdateUserRequest,
  type UserRole,
} from "../api";
import type { WorkspaceSlotContext } from "../App";
import "./AdminUsers.css";

export const USERNAME_PATTERN = /^[a-z0-9][a-z0-9-]{1,31}$/;
export const GRANT_PATTERN = /^[a-z0-9][a-z0-9._:/-]{0,63}$/;

export const DEFAULT_SERVICE_GRANTS = [
  "bench:member",
  "bench:admin",
  "router:inference",
  "memory:personal",
] as const;

export interface AdminUsersProps {
  context: WorkspaceSlotContext;
}

interface UserDraft {
  role: UserRole;
  grants: string[];
  disabled: boolean;
}

/** Stores ONLY fields explicitly modified by the operator in a row drawer. */
interface UserDraftPatch {
  role?: UserRole;
  /** Per-grant deltas: true = explicitly add, false = explicitly remove. */
  grantDeltas?: Map<string, boolean>;
  disabled?: boolean;
}

interface CreateFormState {
  username: string;
  email: string;
  role: UserRole;
  grants: string[];
  customGrant: string;
  sendPasswordSetupEmail: boolean;
}

export interface CreateFormErrors {
  username?: string;
  email?: string;
  role?: string;
  grants?: string;
  customGrant?: string;
}

interface RowFeedback {
  kind: "ok" | "error";
  message: string;
}

const INITIAL_CREATE_FORM: CreateFormState = {
  username: "",
  email: "",
  role: "member",
  grants: ["bench:member"],
  customGrant: "",
  sendPasswordSetupEmail: true,
};

function isAbortError(err: unknown): boolean {
  return err instanceof Error && err.name === "AbortError";
}

function hasControlChars(value: string): boolean {
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if (code < 0x20 || code === 0x7f) {
      return true;
    }
  }
  return false;
}

export function isValidEmailAddress(email: string): boolean {
  if (
    email.length < 3 ||
    email.length > 254 ||
    email.trim() !== email ||
    hasControlChars(email)
  ) {
    return false;
  }
  if (/[\s<>"'\\]/.test(email)) {
    return false;
  }
  const atIndex = email.lastIndexOf("@");
  if (atIndex <= 0 || atIndex >= email.length - 1) {
    return false;
  }
  if (email.indexOf("@") !== atIndex) {
    return false;
  }
  const domain = email.slice(atIndex + 1);
  if (
    !domain.includes(".") ||
    domain.startsWith(".") ||
    domain.endsWith(".") ||
    domain.includes("..")
  ) {
    return false;
  }
  return true;
}

function usernameHint(connectEnrollment: boolean): string {
  return connectEnrollment
    ? "Start with a lowercase letter. Use 2–32 lowercase letters, digits, or hyphens."
    : "Use 2–32 lowercase letters, digits, or hyphens, starting with a letter or digit.";
}

export function validateCreateUserForm(
  form: Pick<CreateFormState, "username" | "email" | "role" | "grants">,
  connectEnrollment = false
): CreateFormErrors {
  const errors: CreateFormErrors = {};

  if (!form.username) {
    errors.username = "Username is required.";
  } else if (!USERNAME_PATTERN.test(form.username) || (connectEnrollment && !/^[a-z]/.test(form.username))) {
    errors.username = usernameHint(connectEnrollment);
  }

  if (!form.email) {
    errors.email = "Email address is required.";
  } else if (!isValidEmailAddress(form.email)) {
    errors.email = "Enter a valid bare email address (e.g. alice@example.test).";
  }

  if (form.role !== "member" && form.role !== "admin") {
    errors.role = "Role must be member or admin.";
  }

  if (form.grants.length < 1) {
    errors.grants = "Select at least 1 initial service grant.";
  } else {
    const seen = new Set<string>();
    for (const grant of form.grants) {
      if (!GRANT_PATTERN.test(grant)) {
        errors.grants = `Grant "${grant}" contains unsupported characters.`;
        break;
      }
      if (seen.has(grant)) {
        errors.grants = `Duplicate grant "${grant}" is not allowed.`;
        break;
      }
      seen.add(grant);
    }
  }

  return errors;
}

function normalizeGrants(grants: readonly string[]): string[] {
  return [...new Set(grants)].sort();
}

function areGrantsEqual(a: readonly string[], b: readonly string[]): boolean {
  const left = normalizeGrants(a);
  const right = normalizeGrants(b);
  if (left.length !== right.length) {
    return false;
  }
  return left.every((val, idx) => val === right[idx]);
}

function applyGrantDeltas(
  baseGrants: readonly string[],
  deltas: ReadonlyMap<string, boolean> | undefined
): string[] {
  const seen = new Set<string>();
  const result: string[] = [];
  for (const grant of baseGrants) {
    if (seen.has(grant)) continue;
    seen.add(grant);
    if (deltas?.get(grant) === false) continue;
    result.push(grant);
  }
  if (deltas) {
    for (const [grant, desired] of deltas.entries()) {
      if (desired && !seen.has(grant)) {
        seen.add(grant);
        result.push(grant);
      }
    }
  }
  return result;
}

function resolveUserDraft(
  user: AdminUser,
  patch: UserDraftPatch | undefined
): UserDraft {
  return {
    role: patch?.role ?? user.role,
    grants: applyGrantDeltas(user.grants, patch?.grantDeltas),
    disabled: patch?.disabled ?? user.disabled,
  };
}

function prunePatchAgainstUser(
  user: AdminUser,
  patch: UserDraftPatch
): UserDraftPatch | null {
  const next: UserDraftPatch = {};
  if (patch.role !== undefined && patch.role !== user.role) {
    next.role = patch.role;
  }
  if (patch.grantDeltas && patch.grantDeltas.size > 0) {
    const baseSet = new Set(user.grants);
    const nextDeltas = new Map<string, boolean>();
    for (const [grant, desired] of patch.grantDeltas.entries()) {
      if (desired !== baseSet.has(grant)) {
        nextDeltas.set(grant, desired);
      }
    }
    if (nextDeltas.size > 0) {
      next.grantDeltas = nextDeltas;
    }
  }
  if (patch.disabled !== undefined && patch.disabled !== user.disabled) {
    next.disabled = patch.disabled;
  }
  return next.role !== undefined ||
    next.grantDeltas !== undefined ||
    next.disabled !== undefined
    ? next
    : null;
}

function isProtectedUser(
  user: AdminUser,
  sessionPrincipal: string | undefined
): { isSelf: boolean; isProtectedOperator: boolean } {
  const isSelf = Boolean(
    sessionPrincipal && user.principal === sessionPrincipal
  );
  const isProtectedOperator = Boolean(
    user.protected || user.track === "operator" || user.username === "operator"
  );
  return { isSelf, isProtectedOperator };
}

function isSessionAuthzFailure(err: ApiError): boolean {
  if (err.status !== 403) {
    return false;
  }
  const code = err.code.toLowerCase();
  if (
    code === "cannot_modify_self" ||
    code === "cannot_delete_self" ||
    code === "protected_principal" ||
    code.startsWith("csrf")
  ) {
    return false;
  }
  return true;
}

function shortenPrincipal(principal: string): string {
  if (principal.length <= 24) {
    return principal;
  }
  return `${principal.slice(0, 14)}…${principal.slice(-8)}`;
}

function formatTimestamp(iso: string): string {
  const parsed = Date.parse(iso);
  if (Number.isNaN(parsed)) {
    return iso;
  }
  return new Date(parsed).toISOString().replace("T", " ").slice(0, 16) + " UTC";
}

function syncDialogOpen(dlg: HTMLDialogElement | null, open: boolean): void {
  if (!dlg) return;
  if (open) {
    if (!dlg.open) {
      if (typeof dlg.showModal === "function") {
        dlg.showModal();
      } else {
        dlg.setAttribute("open", "");
      }
    }
  } else if (dlg.open) {
    if (typeof dlg.close === "function") {
      dlg.close();
    } else {
      dlg.removeAttribute("open");
    }
  }
}

function normalizeAdminUser(user: AdminUser): AdminUser {
  return {
    ...user,
    grants: Array.isArray(user.grants) ? [...user.grants] : [],
    disabled: Boolean(user.disabled),
  };
}

export function AdminUsers({ context }: AdminUsersProps) {
  const { api, session, navigate, notify } = context;
  const isAdminSession = session?.role === "admin";
  const sessionKey = `${session?.principal ?? ""}:${session?.role ?? ""}`;

  const [users, setUsers] = useState<AdminUser[]>([]);
  const [hasLoadedDirectory, setHasLoadedDirectory] = useState<boolean>(false);
  const [loading, setLoading] = useState<boolean>(isAdminSession);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [accessDenied, setAccessDenied] = useState<boolean>(!isAdminSession);
  const [accessDeniedMessage, setAccessDeniedMessage] = useState<string>(
    "Administrator privileges are required to view or modify users and grants."
  );

  const [searchQuery, setSearchQuery] = useState("");
  const [expandedPrincipal, setExpandedPrincipal] = useState<string | null>(
    null
  );
  const [draftPatches, setDraftPatches] = useState<Map<string, UserDraftPatch>>(
    () => new Map()
  );
  const [rowCustomGrants, setRowCustomGrants] = useState<Map<string, string>>(
    () => new Map()
  );
  const [rowCustomGrantErrors, setRowCustomGrantErrors] = useState<
    Map<string, string>
  >(() => new Map());
  const [savingPrincipals, setSavingPrincipals] = useState<Set<string>>(
    () => new Set()
  );
  const [rowFeedback, setRowFeedback] = useState<Map<string, RowFeedback>>(
    () => new Map()
  );
  const [bannerFeedback, setBannerFeedback] = useState<RowFeedback | null>(
    null
  );

  const [connectEnrollment, setConnectEnrollment] = useState(false);
  // Create user modal state
  const [createOpen, setCreateOpen] = useState(false);
  const [createForm, setCreateForm] =
    useState<CreateFormState>(INITIAL_CREATE_FORM);
  const [createErrors, setCreateErrors] = useState<CreateFormErrors>({});
  const [createSubmitError, setCreateSubmitError] = useState<string | null>(
    null
  );
  const [creating, setCreating] = useState(false);

  // Delete user modal state
  const [deleteTarget, setDeleteTarget] = useState<AdminUser | null>(null);
  const [deleteConfirmInput, setDeleteConfirmInput] = useState("");
  const [deleteError, setDeleteError] = useState<string | null>(null);
  const [deleting, setDeleting] = useState(false);

  const createDialogRef = useRef<HTMLDialogElement | null>(null);
  const deleteDialogRef = useRef<HTMLDialogElement | null>(null);
  const createUsernameInputRef = useRef<HTMLInputElement | null>(null);
  const deleteConfirmInputRef = useRef<HTMLInputElement | null>(null);
  const loadAbortRef = useRef<AbortController | null>(null);
  const loadEpochRef = useRef<number>(0);
  const accessDeniedRef = useRef<boolean>(!isAdminSession);

  const idPrefix = useId();
  const searchInputId = `${idPrefix}-search`;
  const createTitleId = `${idPrefix}-create-title`;
  const deleteTitleId = `${idPrefix}-delete-title`;

  const invalidatePendingLoads = useCallback(() => {
    loadEpochRef.current += 1;
    loadAbortRef.current?.abort();
    loadAbortRef.current = null;
    setLoading(false);
  }, []);

  const clearAllSensitiveState = useCallback(
    (message?: string) => {
      invalidatePendingLoads();
      accessDeniedRef.current = true;

      setUsers([]);
      setHasLoadedDirectory(false);
      setDraftPatches(new Map());
      setExpandedPrincipal(null);
      setRowCustomGrants(new Map());
      setRowCustomGrantErrors(new Map());
      setSavingPrincipals(new Set());
      setRowFeedback(new Map());
      setBannerFeedback(null);
      setCreateOpen(false);
      setCreateForm(INITIAL_CREATE_FORM);
      setCreateErrors({});
      setCreateSubmitError(null);
      setDeleteTarget(null);
      setDeleteConfirmInput("");
      setDeleteError(null);
      setLoadError(null);
      setAccessDenied(true);
      setAccessDeniedMessage(
        message ??
          "Administrator privileges are required to view or modify users and grants."
      );
    },
    [invalidatePendingLoads]
  );

  const loadUsers = useCallback(
    async (externalSignal?: AbortSignal) => {
      if (session?.role !== "admin" || accessDeniedRef.current) {
        clearAllSensitiveState();
        return;
      }

      loadAbortRef.current?.abort();
      const controller = new AbortController();
      loadAbortRef.current = controller;
      const epoch = ++loadEpochRef.current;

      const onExternalAbort = () => controller.abort();
      if (externalSignal) {
        if (externalSignal.aborted) {
          controller.abort();
          return;
        }
        externalSignal.addEventListener("abort", onExternalAbort, {
          once: true,
        });
      }

      setLoading(true);
      setLoadError(null);

      try {
        const res = await api.listAdminUsers(controller.signal);
        if (
          controller.signal.aborted ||
          epoch !== loadEpochRef.current ||
          accessDeniedRef.current
        ) {
          return;
        }
        const list = Array.isArray(res?.users)
          ? res.users.map(normalizeAdminUser)
          : [];
        const byPrincipal = new Map(list.map((u) => [u.principal, u]));

        setAccessDenied(false);
        setConnectEnrollment(res.connect_enrollment === true);
        setUsers(list);
        setHasLoadedDirectory(true);
        setDraftPatches((prev) => {
          if (prev.size === 0) return prev;
          const next = new Map<string, UserDraftPatch>();
          for (const [principal, patch] of prev.entries()) {
            const refreshedUser = byPrincipal.get(principal);
            if (!refreshedUser) continue;
            const pruned = prunePatchAgainstUser(refreshedUser, patch);
            if (pruned) {
              next.set(principal, pruned);
            }
          }
          return next;
        });
        setExpandedPrincipal((prev) =>
          prev && byPrincipal.has(prev) ? prev : null
        );
        setLoading(false);
      } catch (err) {
        if (
          controller.signal.aborted ||
          isAbortError(err) ||
          epoch !== loadEpochRef.current ||
          accessDeniedRef.current
        ) {
          return;
        }
        if (err instanceof ApiError && err.status === 403) {
          clearAllSensitiveState(err.userMessage);
          return;
        }
        setLoading(false);
        setLoadError(
          err instanceof ApiError
            ? err.userMessage
            : "Unable to load users from the Control API. Try again."
        );
      } finally {
        externalSignal?.removeEventListener("abort", onExternalAbort);
        if (loadAbortRef.current === controller) {
          loadAbortRef.current = null;
        }
      }
    },
    [api, session?.role, clearAllSensitiveState]
  );

  useEffect(() => {
    if (!isAdminSession) {
      clearAllSensitiveState();
      return;
    }

    accessDeniedRef.current = false;
    setAccessDenied(false);
    setHasLoadedDirectory(false);
    const controller = new AbortController();
    void loadUsers(controller.signal);
    return () => {
      controller.abort();
      loadAbortRef.current?.abort();
    };
  }, [isAdminSession, sessionKey, loadUsers, clearAllSensitiveState]);

  useEffect(() => {
    syncDialogOpen(createDialogRef.current, createOpen);
    if (createOpen) {
      createUsernameInputRef.current?.focus();
    }
  }, [createOpen]);

  useEffect(() => {
    syncDialogOpen(deleteDialogRef.current, deleteTarget !== null);
    if (deleteTarget !== null) {
      deleteConfirmInputRef.current?.focus();
    }
  }, [deleteTarget]);

  const grantCatalog = useMemo(() => {
    const set = new Set<string>(DEFAULT_SERVICE_GRANTS);
    for (const user of users) {
      for (const grant of user.grants) {
        set.add(grant);
      }
    }
    for (const grant of createForm.grants) {
      set.add(grant);
    }
    return [...set];
  }, [users, createForm.grants]);

  const filteredUsers = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    if (!q) {
      return users;
    }
    return users.filter(
      (user) =>
        user.username.toLowerCase().includes(q) ||
        user.email.toLowerCase().includes(q) ||
        user.role.toLowerCase().includes(q) ||
        user.principal.toLowerCase().includes(q)
    );
  }, [users, searchQuery]);

  const toggleDrawer = (user: AdminUser) => {
    setExpandedPrincipal((prev) =>
      prev === user.principal ? null : user.principal
    );
  };

  const applyDraftField = (
    user: AdminUser,
    updater: (current: UserDraft, existingPatch: UserDraftPatch) => UserDraftPatch
  ) => {
    setDraftPatches((prev) => {
      const existingPatch = prev.get(user.principal) ?? {};
      const current = resolveUserDraft(user, existingPatch);
      const updatedPatch = updater(current, existingPatch);
      const pruned = prunePatchAgainstUser(user, updatedPatch);
      const next = new Map(prev);
      if (pruned) {
        next.set(user.principal, pruned);
      } else {
        next.delete(user.principal);
      }
      return next;
    });
    setRowFeedback((prev) => {
      if (!prev.has(user.principal)) return prev;
      const next = new Map(prev);
      next.delete(user.principal);
      return next;
    });
  };

  const handleToggleRowGrant = (user: AdminUser, grant: string) => {
    applyDraftField(user, (current, existingPatch) => {
      const nextChecked = !current.grants.includes(grant);
      const nextDeltas = new Map(existingPatch.grantDeltas);
      nextDeltas.set(grant, nextChecked);
      return { ...existingPatch, grantDeltas: nextDeltas };
    });
  };

  const handleAddRowCustomGrant = (user: AdminUser) => {
    const raw = (rowCustomGrants.get(user.principal) ?? "").trim();
    if (!raw) {
      return;
    }
    if (!GRANT_PATTERN.test(raw)) {
      setRowCustomGrantErrors((prev) => {
        const next = new Map(prev);
        next.set(
          user.principal,
          "Grant must start with lowercase letter/digit and use only a-z, 0-9, ., _, :, /, -."
        );
        return next;
      });
      return;
    }
    applyDraftField(user, (current, existingPatch) => {
      if (current.grants.includes(raw)) {
        return existingPatch;
      }
      const nextDeltas = new Map(existingPatch.grantDeltas);
      nextDeltas.set(raw, true);
      return { ...existingPatch, grantDeltas: nextDeltas };
    });
    setRowCustomGrants((prev) => {
      const next = new Map(prev);
      next.delete(user.principal);
      return next;
    });
    setRowCustomGrantErrors((prev) => {
      if (!prev.has(user.principal)) return prev;
      const next = new Map(prev);
      next.delete(user.principal);
      return next;
    });
  };

  const handleResetRow = (user: AdminUser) => {
    setDraftPatches((prev) => {
      if (!prev.has(user.principal)) return prev;
      const next = new Map(prev);
      next.delete(user.principal);
      return next;
    });
    setRowCustomGrants((prev) => {
      if (!prev.has(user.principal)) return prev;
      const next = new Map(prev);
      next.delete(user.principal);
      return next;
    });
    setRowCustomGrantErrors((prev) => {
      if (!prev.has(user.principal)) return prev;
      const next = new Map(prev);
      next.delete(user.principal);
      return next;
    });
    setRowFeedback((prev) => {
      if (!prev.has(user.principal)) return prev;
      const next = new Map(prev);
      next.delete(user.principal);
      return next;
    });
  };

  const handleSaveRow = async (user: AdminUser) => {
    const patch = draftPatches.get(user.principal);
    if (!patch) {
      return;
    }
    const draft = resolveUserDraft(user, patch);
    if (!draft.disabled && draft.grants.length === 0) {
      setRowFeedback((prev) => {
        const next = new Map(prev);
        next.set(user.principal, {
          kind: "error",
          message:
            "Active users must have at least 1 service grant. Disable the account to save with 0 grants.",
        });
        return next;
      });
      return;
    }

    const payload: UpdateUserRequest = {};
    if (patch.role !== undefined && patch.role !== user.role) {
      payload.role = patch.role;
    }
    if (
      patch.grantDeltas !== undefined &&
      patch.grantDeltas.size > 0 &&
      !areGrantsEqual(draft.grants, user.grants)
    ) {
      payload.grants = [...draft.grants];
    }
    if (
      (patch.disabled !== undefined && patch.disabled !== user.disabled) ||
      (draft.disabled && draft.grants.length === 0)
    ) {
      payload.disabled = draft.disabled;
    }
    if (
      payload.role === undefined &&
      payload.grants === undefined &&
      payload.disabled === undefined
    ) {
      return;
    }

    invalidatePendingLoads();
    setSavingPrincipals((prev) => {
      const next = new Set(prev);
      next.add(user.principal);
      return next;
    });
    setRowFeedback((prev) => {
      if (!prev.has(user.principal)) return prev;
      const next = new Map(prev);
      next.delete(user.principal);
      return next;
    });

    try {
      const updated = normalizeAdminUser(
        await api.updateAdminUser(user.principal, payload)
      );
      if (accessDeniedRef.current) {
        return;
      }
      invalidatePendingLoads();
      setUsers((prev) =>
        prev.map((item) =>
          item.principal === updated.principal ? updated : item
        )
      );
      setDraftPatches((prev) => {
        const next = new Map(prev);
        next.delete(updated.principal);
        return next;
      });
      setRowFeedback((prev) => {
        const next = new Map(prev);
        next.set(updated.principal, {
          kind: "ok",
          message: `Saved updates for @${updated.username}.`,
        });
        return next;
      });
      notify(`Updated @${updated.username}.`, "ok");
    } catch (err) {
      if (err instanceof ApiError && isSessionAuthzFailure(err)) {
        clearAllSensitiveState(err.userMessage);
        return;
      }
      if (accessDeniedRef.current) {
        return;
      }
      const message =
        err instanceof ApiError
          ? err.userMessage
          : "Unable to save user changes. Try again.";
      setRowFeedback((prev) => {
        const next = new Map(prev);
        next.set(user.principal, { kind: "error", message });
        return next;
      });
    } finally {
      setSavingPrincipals((prev) => {
        if (!prev.has(user.principal)) return prev;
        const next = new Set(prev);
        next.delete(user.principal);
        return next;
      });
    }
  };

  // Create User Modal Handlers
  const openCreateModal = () => {
    if (!hasLoadedDirectory) return;
    setCreateForm(INITIAL_CREATE_FORM);
    setCreateErrors({});
    setCreateSubmitError(null);
    setCreateOpen(true);
  };

  const closeCreateModal = () => {
    if (creating) return;
    setCreateOpen(false);
  };

  const toggleCreateGrant = (grant: string) => {
    setCreateForm((prev) => {
      const exists = prev.grants.includes(grant);
      const grants = exists
        ? prev.grants.filter((g) => g !== grant)
        : [...prev.grants, grant];
      return { ...prev, grants };
    });
    setCreateErrors((prev) => ({ ...prev, grants: undefined }));
  };

  const handleAddCreateCustomGrant = () => {
    const raw = createForm.customGrant.trim();
    if (!raw) return;
    if (!GRANT_PATTERN.test(raw)) {
      setCreateErrors((prev) => ({
        ...prev,
        customGrant:
          "Grant must start with lowercase letter/digit and use only a-z, 0-9, ., _, :, /, -.",
      }));
      return;
    }
    setCreateForm((prev) => ({
      ...prev,
      grants: prev.grants.includes(raw) ? prev.grants : [...prev.grants, raw],
      customGrant: "",
    }));
    setCreateErrors((prev) => ({
      ...prev,
      grants: undefined,
      customGrant: undefined,
    }));
  };

  const handleCreateSubmit = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (!hasLoadedDirectory) return;
    setCreateSubmitError(null);

    const validationErrors = validateCreateUserForm(createForm, connectEnrollment);
    if (Object.keys(validationErrors).length > 0) {
      setCreateErrors(validationErrors);
      return;
    }

    const payload: CreateUserRequest = {
      username: createForm.username,
      email: createForm.email,
      role: createForm.role,
      grants: connectEnrollment ? ["bench"] : [...createForm.grants],
      send_password_setup_email: createForm.sendPasswordSetupEmail,
    };

    invalidatePendingLoads();
    setCreating(true);
    try {
      const created = normalizeAdminUser(await api.createAdminUser(payload));
      if (accessDeniedRef.current) {
        return;
      }
      invalidatePendingLoads();
      setUsers((prev) => [...prev, created]);
      setCreateOpen(false);
      setCreateForm(INITIAL_CREATE_FORM);
      setCreateErrors({});
      const successMessage = connectEnrollment
        ? `Setup email requested for @${created.username}. Open a channel and choose Invite.`
        : created.password_setup_requested
        ? `Created @${created.username} and dispatched password setup email.`
        : `Created @${created.username}.`;
      setBannerFeedback({ kind: "ok", message: successMessage });
      notify(successMessage, "ok");
    } catch (err) {
      if (err instanceof ApiError && isSessionAuthzFailure(err)) {
        clearAllSensitiveState(err.userMessage);
        return;
      }
      if (accessDeniedRef.current) {
        return;
      }
      setCreateSubmitError(
        connectEnrollment
          ? "Invitation unconfirmed. Check Users & access and Connect before retrying."
          : err instanceof ApiError
          ? err.userMessage
          : "Unable to create user account. Review the fields and try again."
      );
    } finally {
      setCreating(false);
    }
  };

  // Delete User Modal Handlers
  const openDeleteModal = (user: AdminUser) => {
    const { isSelf, isProtectedOperator } = isProtectedUser(
      user,
      session?.principal
    );
    if (isSelf || isProtectedOperator) {
      return;
    }
    setDeleteTarget(user);
    setDeleteConfirmInput("");
    setDeleteError(null);
  };

  const closeDeleteModal = () => {
    if (deleting) return;
    setDeleteTarget(null);
    setDeleteConfirmInput("");
    setDeleteError(null);
  };

  const handleConfirmDelete = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (!deleteTarget) return;

    if (deleteConfirmInput !== deleteTarget.username) {
      setDeleteError(
        `Type the exact username "${deleteTarget.username}" to enable permanent deletion.`
      );
      return;
    }

    invalidatePendingLoads();
    setDeleting(true);
    setDeleteError(null);

    try {
      await api.deleteAdminUser(deleteTarget.principal, {
        confirm_username: deleteConfirmInput,
        confirm: true,
      });
      if (accessDeniedRef.current) {
        return;
      }
      invalidatePendingLoads();
      const deletedUsername = deleteTarget.username;
      const deletedPrincipal = deleteTarget.principal;
      setUsers((prev) =>
        prev.filter((item) => item.principal !== deletedPrincipal)
      );
      setDraftPatches((prev) => {
        if (!prev.has(deletedPrincipal)) return prev;
        const next = new Map(prev);
        next.delete(deletedPrincipal);
        return next;
      });
      setRowFeedback((prev) => {
        if (!prev.has(deletedPrincipal)) return prev;
        const next = new Map(prev);
        next.delete(deletedPrincipal);
        return next;
      });
      if (expandedPrincipal === deletedPrincipal) {
        setExpandedPrincipal(null);
      }
      setDeleteTarget(null);
      setDeleteConfirmInput("");
      const message = `Permanently deleted @${deletedUsername}.`;
      setBannerFeedback({ kind: "ok", message });
      notify(message, "ok");
    } catch (err) {
      if (err instanceof ApiError && isSessionAuthzFailure(err)) {
        clearAllSensitiveState(err.userMessage);
        return;
      }
      if (accessDeniedRef.current) {
        return;
      }
      setDeleteError(
        err instanceof ApiError
          ? err.userMessage
          : "Unable to delete user account. Try again."
      );
    } finally {
      setDeleting(false);
    }
  };

  if (accessDenied || !isAdminSession) {
    return (
      <section className="admin-view" aria-label="Users and Grants">
        <div className="ws-head">
          <div>
            <h1>Users &amp; Grants</h1>
            <p>Operator Console user provisioning and service grant control.</p>
          </div>
        </div>
        <div className="ws-body">
          <div className="admin-denied-card" role="alert">
            <div className="admin-denied-head">
              <h2>Access denied</h2>
              <span className="stamp stamp-red">403 Forbidden</span>
            </div>
            <p className="admin-denied-copy">{accessDeniedMessage}</p>
            <div className="admin-denied-actions">
              <button
                type="button"
                className="btn btn-primary"
                onClick={() => navigate("active")}
              >
                Return to Active Bench
              </button>
            </div>
          </div>
        </div>
      </section>
    );
  }

  return (
    <section className="admin-view" aria-label="Users and Grants">
      <div className="ws-head">
        <h1>Users &amp; Grants</h1>
        <div className="ws-actions">
          <RefreshButton loading={loading} onRefresh={loadUsers} />
          <button
            type="button"
            className="btn btn-primary"
            disabled={!hasLoadedDirectory}
            onClick={openCreateModal}
          >
            {connectEnrollment ? "+ Invite member" : "+ Create user"}
          </button>
        </div>
      </div>

      <div className="ws-body">
        {bannerFeedback && (
          <div
            className={`inline-alert ${bannerFeedback.kind}`}
            role={bannerFeedback.kind === "error" ? "alert" : "status"}
            aria-live="polite"
          >
            {bannerFeedback.message}
          </div>
        )}

        {loadError && (
          <div className="inline-alert error" role="alert">
            {loadError}
          </div>
        )}

        <div className="admin-toolbar">
          <div className="admin-search-wrap">
            <label className="sr-only" htmlFor={searchInputId}>
              Search users by username, email, role, or principal
            </label>
            <input
              id={searchInputId}
              type="search"
              className="input admin-search-input"
              value={searchQuery}
              onChange={(event) => setSearchQuery(event.target.value)}
              placeholder="Search by username, email, role, or principal…"
              aria-label="Search users"
            />
            {searchQuery.trim() !== "" && (
              <button
                type="button"
                className="btn btn-sm"
                onClick={() => setSearchQuery("")}
              >
                Clear
              </button>
            )}
          </div>
          <div className="admin-toolbar-meta">
            <span className="admin-count" aria-live="polite">
              {filteredUsers.length} of {users.length}{" "}
              {users.length === 1 ? "user" : "users"}
            </span>
          </div>
        </div>

        {loading && users.length === 0 ? (
          <div className="card" role="status" aria-live="polite">
            <p className="muted">Loading user directory…</p>
          </div>
        ) : loadError && users.length === 0 ? (
          <div className="admin-empty-state">
            <h2>User directory unavailable</h2>
            <p>
              Retry loading user accounts after verifying Control API
              availability.
            </p>
            <button
              type="button"
              className="btn"
              onClick={() => void loadUsers()}
            >
              Retry
            </button>
          </div>
        ) : hasLoadedDirectory && !loadError && !loading && users.length === 0 ? (
          <div className="admin-empty-state">
            <h2>No user accounts found</h2>
            <p>
              Create the first tenant account to assign initial bench grants and
              dispatch a password setup email.
            </p>
            <button
              type="button"
              className="btn btn-primary"
              onClick={openCreateModal}
            >
              {connectEnrollment ? "+ Invite member" : "+ Create user"}
            </button>
          </div>
        ) : filteredUsers.length === 0 ? (
          <div className="admin-empty-state">
            <h2>No matching users</h2>
            <p>
              No user accounts matched &ldquo;{searchQuery.trim()}&rdquo; across
              username, email, role, or principal.
            </p>
            <button
              type="button"
              className="btn"
              onClick={() => setSearchQuery("")}
            >
              Clear search
            </button>
          </div>
        ) : (
          <div className="admin-table-wrap">
            <table className="admin-users-table">
              <thead>
                <tr>
                  <th scope="col">User</th>
                  <th scope="col">Role</th>
                  <th scope="col">Grants</th>
                  <th scope="col">Status</th>
                  <th scope="col">Actions</th>
                </tr>
              </thead>
              <tbody>
                {filteredUsers.map((user) => {
                  const isExpanded = expandedPrincipal === user.principal;
                  const patch = draftPatches.get(user.principal);
                  const draft = resolveUserDraft(user, patch);
                  const dirty = patch !== undefined;
                  const isSaving = savingPrincipals.has(user.principal);
                  const { isSelf, isProtectedOperator } = isProtectedUser(
                    user,
                    session?.principal
                  );
                  const lockPrivilegeFields = isSelf || isProtectedOperator;
                  const grantsMissingWhileEnabled =
                    !draft.disabled && draft.grants.length === 0;
                  const drawerId = `${idPrefix}-drawer-${user.username}`;
                  const roleSelectId = `${idPrefix}-role-${user.username}`;
                  const feedback = rowFeedback.get(user.principal);
                  const rowGrantOptions = isExpanded
                    ? [...new Set([...grantCatalog, ...draft.grants])]
                    : [];

                  return (
                    <Fragment key={user.principal}>
                      <tr
                        className={`admin-user-row${isExpanded ? " is-expanded" : ""}`}
                      >
                        <td>
                          <div className="admin-user-cell">
                            <div className="admin-user-name-line">
                              <span className="admin-username">
                                @{user.username}
                              </span>
                              {isSelf && (
                                <span className="stamp stamp-cobalt">You</span>
                              )}
                              {isProtectedOperator && (
                                <span className="stamp stamp-muted">
                                  Protected
                                </span>
                              )}
                            </div>
                            <span className="admin-user-email">
                              {user.email}
                            </span>
                            <span
                              className="admin-principal-short"
                              title={user.principal}
                            >
                              {shortenPrincipal(user.principal)}
                            </span>
                          </div>
                        </td>
                        <td>
                          <span
                            className={
                              user.role === "admin"
                                ? "stamp stamp-red"
                                : "stamp stamp-cobalt"
                            }
                          >
                            {user.role}
                          </span>
                        </td>
                        <td>
                          {user.grants.length === 0 ? (
                            <span className="mono-muted">0 services</span>
                          ) : (
                            <div className="chip-list">
                              {user.grants.map((grant) => (
                                <span key={grant} className="chip">
                                  {grant}
                                </span>
                              ))}
                            </div>
                          )}
                        </td>
                        <td>
                          <span
                            className={
                              user.disabled ? "stamp stamp-amber" : "stamp"
                            }
                          >
                            {user.disabled ? "Disabled" : "Active"}
                          </span>
                        </td>
                        <td>
                          <div className="admin-row-actions">
                            <button
                              type="button"
                              className="btn btn-sm"
                              aria-expanded={isExpanded}
                              aria-controls={drawerId}
                              aria-label={
                                isExpanded
                                  ? `Collapse details for @${user.username}`
                                  : `Edit @${user.username}`
                              }
                              onClick={() => toggleDrawer(user)}
                            >
                              <Icon name={isExpanded ? "close" : "edit"} /> {isExpanded ? "Close" : "Edit"}
                            </button>
                          </div>
                        </td>
                      </tr>

                      {isExpanded && (
                        <tr className="admin-drawer-row">
                          <td colSpan={5}>
                            <div
                              id={drawerId}
                              className="admin-drawer"
                              aria-label={`Edit settings for @${user.username}`}
                            >
                              <div className="admin-drawer-meta">
                                <div className="admin-meta-pair">
                                  <span className="admin-meta-key">
                                    Principal
                                  </span>
                                  <span className="admin-meta-val">
                                    {user.principal}
                                  </span>
                                </div>
                                {user.sandbox_id && (
                                  <div className="admin-meta-pair">
                                    <span className="admin-meta-key">
                                      Sandbox
                                    </span>
                                    <span className="admin-meta-val">
                                      {user.sandbox_id}
                                    </span>
                                  </div>
                                )}
                                <div className="admin-meta-pair">
                                  <span className="admin-meta-key">
                                    Created
                                  </span>
                                  <span className="admin-meta-val">
                                    {formatTimestamp(user.created_at)}
                                  </span>
                                </div>
                              </div>

                              <div className="admin-drawer-grid">
                                <div className="admin-field-stack">
                                  <div className="admin-field">
                                    <label
                                      className="label"
                                      htmlFor={roleSelectId}
                                    >
                                      Account role
                                    </label>
                                    <select
                                      id={roleSelectId}
                                      className="input"
                                      value={draft.role}
                                      disabled={connectEnrollment || isSaving || lockPrivilegeFields}
                                      onChange={(event) =>
                                        applyDraftField(
                                          user,
                                          (_cur, existingPatch) => ({
                                            ...existingPatch,
                                            role: event.target
                                              .value as UserRole,
                                          })
                                        )
                                      }
                                    >
                                      <option value="member">Member</option>
                                      <option value="admin">Admin</option>
                                    </select>
                                    {lockPrivilegeFields && (
                                      <span className="hint">
                                        {isSelf
                                          ? "You cannot demote or disable your active admin session."
                                          : "The protected operator account cannot be demoted or disabled."}
                                      </span>
                                    )}
                                  </div>

                                  <label
                                    className={`admin-checkbox-row${
                                      isSaving || lockPrivilegeFields
                                        ? " is-disabled"
                                        : ""
                                    }`}
                                  >
                                    <input
                                      type="checkbox"
                                      checked={draft.disabled}
                                      disabled={isSaving || lockPrivilegeFields}
                                      aria-label={`Disable @${user.username}`}
                                      onChange={(event) =>
                                        applyDraftField(
                                          user,
                                          (_cur, existingPatch) => ({
                                            ...existingPatch,
                                            disabled: event.target.checked,
                                          })
                                        )
                                      }
                                    />
                                    <span className="admin-checkbox-copy">
                                      <strong>{connectEnrollment ? "Disable Bench access" : "Disable account"}</strong>
                                      <span className="muted">
                                        {connectEnrollment ? "Sign-in and role are managed by Connect." : "Blocks access and allows saving with 0 service grants."}
                                      </span>
                                    </span>
                                  </label>
                                </div>

                                <fieldset disabled={connectEnrollment} className="admin-grants-fieldset">
                                  <legend>
                                    Service grants ({draft.grants.length})
                                  </legend>
                                  <div className="admin-grants-grid">
                                    {rowGrantOptions.map((grant) => {
                                      const checked =
                                        draft.grants.includes(grant);
                                      return (
                                        <label
                                          key={grant}
                                          className="admin-grant-option"
                                        >
                                          <input
                                            type="checkbox"
                                            checked={checked}
                                            disabled={isSaving}
                                            aria-label={`Grant ${grant} for @${user.username}`}
                                            onChange={() =>
                                              handleToggleRowGrant(user, grant)
                                            }
                                          />
                                          <span>{grant}</span>
                                        </label>
                                      );
                                    })}
                                  </div>

                                  <div className="admin-custom-grant-row">
                                    <input
                                      type="text"
                                      className="input input-sm"
                                      value={
                                        rowCustomGrants.get(user.principal) ??
                                        ""
                                      }
                                      disabled={isSaving}
                                      placeholder="Add custom grant (e.g. swarm:board)"
                                      aria-label={`Custom grant for @${user.username}`}
                                      onChange={(event) => {
                                        const val = event.target.value;
                                        setRowCustomGrants((prev) => {
                                          const next = new Map(prev);
                                          next.set(user.principal, val);
                                          return next;
                                        });
                                        setRowCustomGrantErrors((prev) => {
                                          if (!prev.has(user.principal))
                                            return prev;
                                          const next = new Map(prev);
                                          next.delete(user.principal);
                                          return next;
                                        });
                                      }}
                                    />
                                    <button
                                      type="button"
                                      className="btn btn-sm"
                                      disabled={isSaving}
                                      onClick={() =>
                                        handleAddRowCustomGrant(user)
                                      }
                                    >
                                      Add grant
                                    </button>
                                  </div>

                                  {rowCustomGrantErrors.get(user.principal) && (
                                    <p
                                      className="admin-field-error"
                                      role="alert"
                                    >
                                      {rowCustomGrantErrors.get(user.principal)}
                                    </p>
                                  )}

                                  {grantsMissingWhileEnabled && (
                                    <p
                                      className="admin-field-error"
                                      role="alert"
                                    >
                                      Active users require at least 1 service
                                      grant. Disable the account to save with 0
                                      grants.
                                    </p>
                                  )}
                                </fieldset>
                              </div>

                              {feedback && (
                                <div
                                  className={`inline-alert ${feedback.kind}`}
                                  role={
                                    feedback.kind === "error"
                                      ? "alert"
                                      : "status"
                                  }
                                  aria-live="polite"
                                >
                                  {feedback.message}
                                </div>
                              )}

                              <div className="admin-drawer-footer">
                                <div className="admin-drawer-footer-left">
                                  <button
                                    type="button"
                                    className="btn btn-danger-outline"
                                    disabled={
                                      connectEnrollment ||
                                      isSaving ||
                                      isSelf ||
                                      isProtectedOperator
                                    }
                                    aria-label={`Delete @${user.username}`}
                                    onClick={() => openDeleteModal(user)}
                                  >
                                    Delete user…
                                  </button>
                                  {(isSelf || isProtectedOperator) && (
                                    <span className="hint">
                                      {isSelf
                                        ? "Self-deletion is blocked."
                                        : "Protected operator account cannot be deleted."}
                                    </span>
                                  )}
                                </div>

                                <div className="admin-drawer-footer-right">
                                  <button
                                    type="button"
                                    className="btn"
                                    disabled={!dirty || isSaving}
                                    onClick={() => handleResetRow(user)}
                                  >
                                    Reset
                                  </button>
                                  <button
                                    type="button"
                                    className="btn btn-primary"
                                    disabled={
                                      !dirty ||
                                      isSaving ||
                                      grantsMissingWhileEnabled
                                    }
                                    aria-busy={isSaving}
                                    aria-label={`Save changes for @${user.username}`}
                                    onClick={() => void handleSaveRow(user)}
                                  >
                                    {isSaving ? "Saving…" : "Save changes"}
                                  </button>
                                </div>
                              </div>
                            </div>
                          </td>
                        </tr>
                      )}
                    </Fragment>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* Create User Native <dialog> */}
      <dialog
        ref={createDialogRef}
        className="dialog dialog-md"
        aria-labelledby={createTitleId}
        onCancel={(event) => {
          event.preventDefault();
          closeCreateModal();
        }}
      >
        {createOpen && (
          <form
            className="dialog-shell"
            onSubmit={(event) => void handleCreateSubmit(event)}
            noValidate
          >
            <div className="dialog-head">
              <h2 id={createTitleId}>{connectEnrollment ? "Invite member" : "Create user"}</h2>
              <button
                type="button"
                className="btn btn-sm"
                onClick={closeCreateModal}
                disabled={creating}
              >
                Close
              </button>
            </div>

            <div className="dialog-body">
              {createSubmitError && (
                <div className="inline-alert error" role="alert">
                  {createSubmitError}
                </div>
              )}

              <div className="admin-field">
                <label className="label" htmlFor="create-user-username">
                  Username
                </label>
                <input
                  ref={createUsernameInputRef}
                  id="create-user-username"
                  name="username"
                  type="text"
                  className="input"
                  value={createForm.username}
                  disabled={creating}
                  placeholder="bob"
                  autoComplete="off"
                  aria-describedby="create-user-username-hint"
                  aria-invalid={Boolean(createErrors.username)}
                  onChange={(event) => {
                    setCreateForm((prev) => ({
                      ...prev,
                      username: event.target.value,
                    }));
                    setCreateErrors((prev) => ({
                      ...prev,
                      username: undefined,
                    }));
                  }}
                />
                {createErrors.username ? (
                  <p id="create-user-username-hint" className="admin-field-error" role="alert">
                    {createErrors.username}
                  </p>
                ) : (
                  <span className="hint" id="create-user-username-hint">
                    {usernameHint(connectEnrollment)}
                  </span>
                )}
              </div>

              <div className="admin-field">
                <label className="label" htmlFor="create-user-email">
                  Email address
                </label>
                <input
                  id="create-user-email"
                  name="email"
                  type="email"
                  className="input"
                  value={createForm.email}
                  disabled={creating}
                  placeholder="bob@example.test"
                  autoComplete="off"
                  aria-invalid={Boolean(createErrors.email)}
                  onChange={(event) => {
                    setCreateForm((prev) => ({
                      ...prev,
                      email: event.target.value,
                    }));
                    setCreateErrors((prev) => ({ ...prev, email: undefined }));
                  }}
                />
                {createErrors.email && (
                  <p className="admin-field-error" role="alert">
                    {createErrors.email}
                  </p>
                )}
              </div>

              {connectEnrollment ? (
                <p className="muted">
                  Connect will email a setup link for a new Bench member. They get a private
                  workspace. Invite them to your channel separately.
                </p>
              ) : <>
              <div className="admin-field">
                <label className="label" htmlFor="create-user-role">
                  Role
                </label>
                <select
                  id="create-user-role"
                  name="role"
                  className="input"
                  value={createForm.role}
                  disabled={creating}
                  onChange={(event) => {
                    setCreateForm((prev) => ({
                      ...prev,
                      role: event.target.value as UserRole,
                    }));
                    setCreateErrors((prev) => ({ ...prev, role: undefined }));
                  }}
                >
                  <option value="member">Member</option>
                  <option value="admin">Admin</option>
                </select>
                {createErrors.role && (
                  <p className="admin-field-error" role="alert">
                    {createErrors.role}
                  </p>
                )}
              </div>

              <fieldset className="admin-grants-fieldset">
                <legend>Initial grants ({createForm.grants.length})</legend>
                <div className="admin-grants-grid">
                  {grantCatalog.map((grant) => (
                    <label key={grant} className="admin-grant-option">
                      <input
                        type="checkbox"
                        checked={createForm.grants.includes(grant)}
                        disabled={creating}
                        onChange={() => toggleCreateGrant(grant)}
                      />
                      <span>{grant}</span>
                    </label>
                  ))}
                </div>

                <div className="admin-custom-grant-row">
                  <input
                    type="text"
                    className="input input-sm"
                    value={createForm.customGrant}
                    disabled={creating}
                    placeholder="Add custom initial grant"
                    aria-label="Custom initial grant"
                    onChange={(event) => {
                      setCreateForm((prev) => ({
                        ...prev,
                        customGrant: event.target.value,
                      }));
                      setCreateErrors((prev) => ({
                        ...prev,
                        customGrant: undefined,
                      }));
                    }}
                  />
                  <button
                    type="button"
                    className="btn btn-sm"
                    disabled={creating}
                    onClick={handleAddCreateCustomGrant}
                  >
                    Add grant
                  </button>
                </div>

                {createErrors.customGrant && (
                  <p className="admin-field-error" role="alert">
                    {createErrors.customGrant}
                  </p>
                )}
                {createErrors.grants && (
                  <p className="admin-field-error" role="alert">
                    {createErrors.grants}
                  </p>
                )}
              </fieldset>

              <label className="admin-checkbox-row">
                <input
                  type="checkbox"
                  checked={createForm.sendPasswordSetupEmail}
                  disabled={creating}
                  onChange={(event) =>
                    setCreateForm((prev) => ({
                      ...prev,
                      sendPasswordSetupEmail: event.target.checked,
                    }))
                  }
                />
                <span className="admin-checkbox-copy">
                  <strong>Send password setup email</strong>
                  <span className="muted">
                    Dispatch an identity setup link to the user&rsquo;s email
                    address upon creation.
                  </span>
                </span>
              </label>
              </>}
            </div>

            <div className="dialog-foot">
              <button
                type="button"
                className="btn"
                onClick={closeCreateModal}
                disabled={creating}
              >
                Cancel
              </button>
              <button
                type="submit"
                className="btn btn-primary"
                disabled={creating}
                aria-busy={creating}
              >
                {creating ? "Creating…" : connectEnrollment ? "Send invitation" : "Create user"}
              </button>
            </div>
          </form>
        )}
      </dialog>

      {/* Typed-Username Permanent Delete Native <dialog> */}
      <dialog
        ref={deleteDialogRef}
        className="dialog dialog-sm"
        aria-labelledby={deleteTitleId}
        onCancel={(event) => {
          event.preventDefault();
          closeDeleteModal();
        }}
      >
        {deleteTarget && (
          <form
            className="dialog-shell"
            onSubmit={(event) => void handleConfirmDelete(event)}
            noValidate
          >
            <div className="dialog-head">
              <h2 id={deleteTitleId}>Permanently delete user</h2>
              <button
                type="button"
                className="btn btn-sm"
                onClick={closeDeleteModal}
                disabled={deleting}
              >
                Close
              </button>
            </div>

            <div className="dialog-body">
              <div className="admin-delete-summary">
                <strong>Permanent action — cannot be undone.</strong>
                <span>
                  Removing <code>@{deleteTarget.username}</code> (
                  {deleteTarget.email}) revokes all grants and removes the
                  account from Operator Console.
                </span>
              </div>

              {deleteError && (
                <div className="inline-alert error" role="alert">
                  {deleteError}
                </div>
              )}

              <div className="admin-field">
                <label className="label" htmlFor="delete-confirm-username">
                  Type <code>{deleteTarget.username}</code> to confirm
                </label>
                <input
                  ref={deleteConfirmInputRef}
                  id="delete-confirm-username"
                  type="text"
                  className="input"
                  value={deleteConfirmInput}
                  disabled={deleting}
                  autoComplete="off"
                  placeholder={deleteTarget.username}
                  onChange={(event) => {
                    setDeleteConfirmInput(event.target.value);
                    setDeleteError(null);
                  }}
                />
              </div>
            </div>

            <div className="dialog-foot">
              <button
                type="button"
                className="btn"
                onClick={closeDeleteModal}
                disabled={deleting}
              >
                Cancel
              </button>
              <button
                type="submit"
                className="btn btn-danger"
                disabled={
                  deleting || deleteConfirmInput !== deleteTarget.username
                }
                aria-busy={deleting}
              >
                {deleting ? "Deleting…" : "Permanently delete"}
              </button>
            </div>
          </form>
        )}
      </dialog>
    </section>
  );
}

export default AdminUsers;
