import {
  useCallback,
  useEffect,
  useId,
  useMemo,
  useRef,
  useState,
  type FormEvent,
  type KeyboardEvent,
} from "react";
import {
  ApiError,
  type CapabilitiesResponse,
  type RouterKeySummary,
} from "../api";
import type { WorkspaceSlotContext } from "../App";
import "./Capabilities.css";

export type CapabilitiesTabId = "router" | "memory" | "cli" | "account";

export interface CreateRouterKeyInput {
  label: string;
  allowed_models: string[];
}

export interface CreatedRouterKeyResult {
  key: RouterKeySummary;
  plaintext_key: string;
}

export interface SaveRouterKeyModelsInput {
  key_id: string | null;
  allowed_models: string[];
}

export interface SaveMemoryDraftInput {
  bank_id?: string;
  content: string;
}

export interface CapabilitiesProps {
  context: WorkspaceSlotContext;
  initialTab?: CapabilitiesTabId;
  memoryIdleTimeoutMs?: number;
  initialMemoryDraft?: string;
  onCreateRouterKey?: (
    input: CreateRouterKeyInput
  ) => Promise<CreatedRouterKeyResult> | CreatedRouterKeyResult;
  onUpdateRouterKeyModels?: (
    input: SaveRouterKeyModelsInput
  ) => Promise<RouterKeySummary | void> | RouterKeySummary | void;
  onRevokeRouterKey?: (keyId: string) => Promise<void> | void;
  onSaveMemoryDraft?: (
    input: SaveMemoryDraftInput
  ) => Promise<void> | void;
}

type CapabilitiesPayload = CapabilitiesResponse & {
  device_login?: {
    enabled?: boolean;
    status?: string;
    url?: string;
  };
  cli_enabled?: boolean;
};

interface OneTimeRevealState {
  keyId: string;
  label: string;
  plaintextKey: string;
  revealed: boolean;
}

interface TabDef {
  id: CapabilitiesTabId;
  label: string;
}

const DEFAULT_MEMORY_IDLE_TIMEOUT_MS = 120_000;
const SYNTHETIC_BENCH_ORIGIN = "https://bench.example.test";
const SYNTHETIC_LOOPBACK_ADDR = "127.0.0.1:18468";

const TABS: readonly TabDef[] = [
  { id: "router", label: "Router API Keys" },
  { id: "memory", label: "Personal Memory" },
  { id: "cli", label: "CLI / SSH" },
  { id: "account", label: "Account" },
];

/**
 * Normalizes a list of /v1/models IDs into a deduplicated, sorted array for
 * deterministic dirty-state comparisons. Safely handles null/non-array Go nil-slice inputs.
 */
export function normalizeModelSet(models: unknown): string[] {
  if (!Array.isArray(models)) {
    return [];
  }
  const unique = new Set<string>();
  for (const model of models) {
    if (typeof model !== "string") continue;
    const trimmed = model.trim();
    if (trimmed) {
      unique.add(trimmed);
    }
  }
  return Array.from(unique).sort((a, b) => a.localeCompare(b));
}

function isKeyRevoked(key: Pick<RouterKeySummary, "status">): boolean {
  return (typeof key.status === "string" ? key.status : "")
    .trim()
    .toLowerCase() === "revoked";
}

function normalizeRouterKey(key: RouterKeySummary): RouterKeySummary {
  return {
    ...key,
    status: typeof key.status === "string" ? key.status : "",
    allowed_models: normalizeModelSet(key.allowed_models),
  };
}

function normalizeCapabilitiesPayload(
  raw: CapabilitiesPayload
): CapabilitiesPayload {
  return {
    ...raw,
    available_models: normalizeModelSet(raw?.available_models),
    router_keys: Array.isArray(raw?.router_keys)
      ? raw.router_keys.map(normalizeRouterKey)
      : [],
  };
}

/**
 * Compares two model lists as normalized sorted sets.
 */
export function areModelSetsEqual(
  a: readonly string[],
  b: readonly string[]
): boolean {
  const normA = normalizeModelSet(a);
  const normB = normalizeModelSet(b);
  if (normA.length !== normB.length) {
    return false;
  }
  for (let i = 0; i < normA.length; i += 1) {
    if (normA[i] !== normB[i]) {
      return false;
    }
  }
  return true;
}

/**
 * Validates that a user-facing account/CLI URL is either a safe same-origin
 * relative path or a well-formed HTTPS URL. Rejects javascript:, data:, http:,
 * protocol-relative //, backslashes, and control characters.
 */
export function isSafeCapabilityUrl(url: string | undefined): boolean {
  if (!url || typeof url !== "string") {
    return false;
  }
  const trimmed = url.trim();
  if (
    !trimmed ||
    trimmed !== url ||
    /[\u0000-\u001f\u007f]/.test(trimmed) ||
    trimmed.includes("\\")
  ) {
    return false;
  }
  if (trimmed.startsWith("/")) {
    return !trimmed.startsWith("//");
  }
  try {
    const parsed = new URL(trimmed);
    return parsed.protocol === "https:" && Boolean(parsed.hostname);
  } catch {
    return false;
  }
}

function isExternalHttpsUrl(url: string): boolean {
  return /^https:\/\//i.test(url);
}

function maskSecret(secret: string): string {
  const len = secret.length;
  if (len <= 8) {
    return "••••••••••••••••";
  }
  return `••••••••••••••••${secret.slice(-4)}`;
}

function formatPrincipalPrefix(principal: string | undefined): string {
  if (!principal) {
    return "Unavailable";
  }
  if (principal.length <= 24) {
    return principal;
  }
  return `${principal.slice(0, 22)}…`;
}

function formatTimestamp(iso: string | undefined): string {
  if (!iso) {
    return "Never";
  }
  const parsed = new Date(iso);
  if (Number.isNaN(parsed.getTime())) {
    return iso;
  }
  return parsed.toISOString().replace("T", " ").replace(/\.\d{3}Z$/, " UTC");
}

function isAbortError(err: unknown): boolean {
  return err instanceof Error && err.name === "AbortError";
}

function toPlainError(
  err: unknown,
  fallback: string
): { status: number | null; message: string } {
  if (err instanceof ApiError) {
    return { status: err.status, message: err.userMessage };
  }
  if (err instanceof Error && err.message.trim()) {
    return { status: null, message: err.message };
  }
  return { status: null, message: fallback };
}

function syncDialogOpen(dialog: HTMLDialogElement | null, open: boolean): void {
  if (!dialog) return;
  if (open) {
    if (!dialog.open) {
      if (typeof dialog.showModal === "function") {
        dialog.showModal();
      } else {
        dialog.setAttribute("open", "");
      }
    }
  } else if (dialog.open) {
    if (typeof dialog.close === "function") {
      dialog.close();
    } else {
      dialog.removeAttribute("open");
    }
  }
}

async function copyTextToClipboard(value: string): Promise<boolean> {
  if (typeof navigator !== "undefined" && navigator.clipboard?.writeText) {
    try {
      await navigator.clipboard.writeText(value);
      return true;
    } catch {
      return false;
    }
  }
  return false;
}

function resolveBenchOrigin(): string {
  if (typeof window !== "undefined") {
    const rawOrigin = window.location?.origin;
    if (rawOrigin && /^https:\/\//i.test(rawOrigin)) {
      return rawOrigin;
    }
  }
  return SYNTHETIC_BENCH_ORIGIN;
}

function resolveBenchHost(origin: string): string {
  try {
    return new URL(origin).host || "bench.example.test";
  } catch {
    return "bench.example.test";
  }
}

export function Capabilities({
  context,
  initialTab = "router",
  memoryIdleTimeoutMs = DEFAULT_MEMORY_IDLE_TIMEOUT_MS,
  initialMemoryDraft,
  onCreateRouterKey,
  onUpdateRouterKeyModels,
  onRevokeRouterKey,
  onSaveMemoryDraft,
}: CapabilitiesProps) {
  const idPrefix = useId();
  const [activeTab, setActiveTab] = useState<CapabilitiesTabId>(initialTab);
  const tabButtonRefs = useRef<Record<CapabilitiesTabId, HTMLButtonElement | null>>({
    router: null,
    memory: null,
    cli: null,
    account: null,
  });

  // Capabilities payload & load status
  const [capabilities, setCapabilities] = useState<CapabilitiesPayload | null>(null);
  const [loading, setLoading] = useState<boolean>(true);
  const [loadError, setLoadError] = useState<{
    status: number | null;
    message: string;
  } | null>(null);

  // Router API Keys state (strictly personal)
  const [routerKeys, setRouterKeys] = useState<RouterKeySummary[]>([]);
  const routerKeysRef = useRef<RouterKeySummary[]>([]);
  routerKeysRef.current = routerKeys;
  const [selectedKeyId, setSelectedKeyId] = useState<string | null>(null);
  const selectedKeyIdRef = useRef<string | null>(null);
  selectedKeyIdRef.current = selectedKeyId;
  const scopeSaveOpRef = useRef<number>(0);
  const [baselineModels, setBaselineModels] = useState<string[]>([]);
  const [selectedModels, setSelectedModels] = useState<string[]>([]);
  const [modelSearch, setModelSearch] = useState<string>("");
  const [savingScopeKeyIds, setSavingScopeKeyIds] = useState<Set<string>>(
    () => new Set()
  );
  const [newKeyLabel, setNewKeyLabel] = useState<string>("");
  const [creatingKey, setCreatingKey] = useState<boolean>(false);
  const [routerActionError, setRouterActionError] = useState<string | null>(null);

  // One-time reveal state + permanent dismissal tracker
  const [oneTimeReveal, setOneTimeReveal] = useState<OneTimeRevealState | null>(null);
  const dismissedRevealIdsRef = useRef<Set<string>>(new Set());

  // Scoped per-key revoke state + <dialog> confirmation target
  const [revokeTarget, setRevokeTarget] = useState<RouterKeySummary | null>(null);
  const [revokingKeyIds, setRevokingKeyIds] = useState<Set<string>>(() => new Set());
  const revokeDialogRef = useRef<HTMLDialogElement | null>(null);

  // Personal Memory state (preserved verbatim across visibilitychange & blur-lock)
  const [memoryDraft, setMemoryDraft] = useState<string>(
    initialMemoryDraft ?? ""
  );
  const [savedMemoryDraft, setSavedMemoryDraft] = useState<string>(
    initialMemoryDraft ?? ""
  );
  const memoryDraftRef = useRef<string>(initialMemoryDraft ?? "");
  memoryDraftRef.current = memoryDraft;
  const savedMemoryDraftRef = useRef<string>(initialMemoryDraft ?? "");
  savedMemoryDraftRef.current = savedMemoryDraft;
  const [isMemoryLocked, setIsMemoryLocked] = useState<boolean>(false);
  const [memoryLockReason, setMemoryLockReason] = useState<
    "idle" | "manual" | "visibility" | null
  >(null);
  const [savingMemory, setSavingMemory] = useState<boolean>(false);
  const [memoryError, setMemoryError] = useState<string | null>(null);
  const [memoryActivityTick, setMemoryActivityTick] = useState<number>(0);

  // Clipboard copied indicator
  const [copiedId, setCopiedId] = useState<string | null>(null);

  const loadCapabilities = useCallback(
    async (signal?: AbortSignal) => {
      setLoading(true);
      setLoadError(null);
      try {
        const raw = (await context.api.getMyCapabilities(
          signal
        )) as CapabilitiesPayload;
        if (signal?.aborted) return;
        const res = normalizeCapabilitiesPayload(raw);
        setCapabilities(res);
        const keys = res.router_keys;
        setRouterKeys(keys);

        scopeSaveOpRef.current += 1;
        const activeKey = keys.find((k) => !isKeyRevoked(k)) ?? null;
        const nextKeyId = activeKey ? activeKey.key_id : null;
        selectedKeyIdRef.current = nextKeyId;
        setSelectedKeyId(nextKeyId);
        const initialAllowed = normalizeModelSet(activeKey?.allowed_models);
        setBaselineModels(initialAllowed);
        setSelectedModels(initialAllowed);

        // Load initial memory draft from Control API when no explicit initialMemoryDraft prop was provided
        if (initialMemoryDraft === undefined) {
          try {
            const mem = await context.api.getMyMemory(signal);
            if (
              !signal?.aborted &&
              mem &&
              typeof mem.content === "string" &&
              memoryDraftRef.current === savedMemoryDraftRef.current
            ) {
              setMemoryDraft(mem.content);
              setSavedMemoryDraft(mem.content);
            }
          } catch {
            // Non-fatal: keep Capabilities operational even if memory profile endpoint is unavailable.
          }
        }
      } catch (err) {
        if (signal?.aborted || isAbortError(err)) return;
        setLoadError(
          toPlainError(
            err,
            "Unable to load your Capabilities configuration. Retry in a moment."
          )
        );
      } finally {
        if (!signal?.aborted) {
          setLoading(false);
        }
      }
    },
    [context.api, initialMemoryDraft]
  );

  useEffect(() => {
    const controller = new AbortController();
    void loadCapabilities(controller.signal);
    return () => controller.abort();
  }, [loadCapabilities]);

  // Sync native <dialog> for Router Key revocation
  useEffect(() => {
    syncDialogOpen(revokeDialogRef.current, revokeTarget !== null);
  }, [revokeTarget]);

  // Personal Memory idle blur-lock timer (NEVER clears memoryDraft)
  useEffect(() => {
    if (
      activeTab !== "memory" ||
      isMemoryLocked ||
      !Number.isFinite(memoryIdleTimeoutMs) ||
      memoryIdleTimeoutMs <= 0
    ) {
      return;
    }
    const timerId = window.setTimeout(() => {
      setIsMemoryLocked(true);
      setMemoryLockReason("idle");
    }, memoryIdleTimeoutMs);
    return () => window.clearTimeout(timerId);
  }, [activeTab, isMemoryLocked, memoryIdleTimeoutMs, memoryActivityTick]);

  // Personal Memory visibilitychange blur-lock (NEVER clears or overwrites memoryDraft)
  useEffect(() => {
    const handleVisibilityChange = () => {
      if (document.hidden && activeTab === "memory") {
        setIsMemoryLocked(true);
        setMemoryLockReason("visibility");
      }
    };
    document.addEventListener("visibilitychange", handleVisibilityChange);
    return () => {
      document.removeEventListener("visibilitychange", handleVisibilityChange);
    };
  }, [activeTab]);

  const bumpMemoryActivity = useCallback(() => {
    if (!isMemoryLocked) {
      setMemoryActivityTick((tick) => tick + 1);
    }
  }, [isMemoryLocked]);

  const availableModels = useMemo(
    () => normalizeModelSet(capabilities?.available_models ?? []),
    [capabilities?.available_models]
  );

  const filteredModels = useMemo(() => {
    const query = modelSearch.trim().toLowerCase();
    if (!query) {
      return availableModels;
    }
    return availableModels.filter((model) =>
      model.toLowerCase().includes(query)
    );
  }, [availableModels, modelSearch]);

  const selectedModelSet = useMemo(
    () => new Set(selectedModels),
    [selectedModels]
  );

  const isModelScopeDirty = useMemo(
    () => !areModelSetsEqual(selectedModels, baselineModels),
    [selectedModels, baselineModels]
  );

  const activeKeyCount = useMemo(
    () => routerKeys.filter((k) => !isKeyRevoked(k)).length,
    [routerKeys]
  );

  const selectedKey = useMemo(() => {
    const found = routerKeys.find((k) => k.key_id === selectedKeyId) ?? null;
    return found && !isKeyRevoked(found) ? found : null;
  }, [routerKeys, selectedKeyId]);

  const isSelectedKeySavingScope = Boolean(
    selectedKey && savingScopeKeyIds.has(selectedKey.key_id)
  );
  const anyScopeSaving = savingScopeKeyIds.size > 0;

  const handleSelectKeyForEditing = useCallback(
    (key: RouterKeySummary) => {
      if (isKeyRevoked(key) || savingScopeKeyIds.has(key.key_id)) return;
      scopeSaveOpRef.current += 1;
      selectedKeyIdRef.current = key.key_id;
      setSelectedKeyId(key.key_id);
      const normalized = normalizeModelSet(key.allowed_models);
      setBaselineModels(normalized);
      setSelectedModels(normalized);
      setRouterActionError(null);
    },
    [savingScopeKeyIds]
  );

  const handleToggleModel = useCallback(
    (model: string) => {
      if (isSelectedKeySavingScope) return;
      setSelectedModels((prev) => {
        const next = new Set(prev);
        if (next.has(model)) {
          next.delete(model);
        } else {
          next.add(model);
        }
        return normalizeModelSet(Array.from(next));
      });
    },
    [isSelectedKeySavingScope]
  );

  const handleSelectAllFiltered = useCallback(() => {
    if (filteredModels.length === 0 || isSelectedKeySavingScope) return;
    setSelectedModels((prev) =>
      normalizeModelSet([...prev, ...filteredModels])
    );
  }, [filteredModels, isSelectedKeySavingScope]);

  const handleClearFiltered = useCallback(() => {
    if (filteredModels.length === 0 || isSelectedKeySavingScope) return;
    const filteredSet = new Set(filteredModels);
    setSelectedModels((prev) =>
      normalizeModelSet(prev.filter((model) => !filteredSet.has(model)))
    );
  }, [filteredModels, isSelectedKeySavingScope]);

  const handleSaveModelScope = useCallback(async () => {
    if (
      !selectedKey ||
      isKeyRevoked(selectedKey) ||
      !isModelScopeDirty ||
      savingScopeKeyIds.has(selectedKey.key_id)
    ) {
      return;
    }
    setRouterActionError(null);
    const targetKeyId = selectedKey.key_id;
    const normalized = normalizeModelSet(selectedModels);

    const opId = ++scopeSaveOpRef.current;
    setSavingScopeKeyIds((prev) => {
      const next = new Set(prev);
      next.add(targetKeyId);
      return next;
    });

    try {
      const updatedRaw = onUpdateRouterKeyModels
        ? await Promise.resolve(
            onUpdateRouterKeyModels({
              key_id: targetKeyId,
              allowed_models: normalized,
            })
          )
        : await context.api.updateRouterKeyModels(targetKeyId, {
            allowed_models: normalized,
          });
      const updated = updatedRaw ? normalizeRouterKey(updatedRaw) : null;
      const committed = updated ? updated.allowed_models : normalized;

      const latestTarget = routerKeysRef.current.find(
        (item) => item.key_id === targetKeyId
      );
      if (!latestTarget || isKeyRevoked(latestTarget)) {
        return;
      }

      setRouterKeys((prev) =>
        prev.map((item) => {
          if (item.key_id !== targetKeyId) return item;
          if (isKeyRevoked(item)) return item;
          return updated ?? { ...item, allowed_models: committed };
        })
      );

      if (
        selectedKeyIdRef.current === targetKeyId &&
        scopeSaveOpRef.current === opId
      ) {
        setBaselineModels(committed);
        setSelectedModels(committed);
      }
      context.notify("Saved /v1/models allowlist.", "ok");
    } catch (err) {
      const { message } = toPlainError(
        err,
        "Unable to save /v1/models allowlist."
      );
      if (
        selectedKeyIdRef.current === targetKeyId &&
        scopeSaveOpRef.current === opId
      ) {
        setRouterActionError(message);
      }
      context.notify(message, "error");
    } finally {
      setSavingScopeKeyIds((prev) => {
        const next = new Set(prev);
        next.delete(targetKeyId);
        return next;
      });
    }
  }, [
    context,
    isModelScopeDirty,
    onUpdateRouterKeyModels,
    savingScopeKeyIds,
    selectedKey,
    selectedModels,
  ]);

  const handleCreateRouterKey = useCallback(
    async (event: FormEvent<HTMLFormElement>) => {
      event.preventDefault();
      const trimmedLabel = newKeyLabel.trim();
      if (!trimmedLabel || creatingKey || oneTimeReveal !== null) return;
      setRouterActionError(null);

      setCreatingKey(true);
      try {
        const normalized = normalizeModelSet(selectedModels);
        const created = onCreateRouterKey
          ? await Promise.resolve(
              onCreateRouterKey({
                label: trimmedLabel,
                allowed_models: normalized,
              })
            )
          : await context.api.createRouterKey({
              label: trimmedLabel,
              allowed_models: normalized,
            });
        const normalizedKey = normalizeRouterKey(created.key);
        setRouterKeys((prev) => [normalizedKey, ...prev]);
        scopeSaveOpRef.current += 1;
        selectedKeyIdRef.current = normalizedKey.key_id;
        setSelectedKeyId(normalizedKey.key_id);
        setBaselineModels(normalizedKey.allowed_models);
        setSelectedModels(normalizedKey.allowed_models);
        setNewKeyLabel("");

        if (!dismissedRevealIdsRef.current.has(normalizedKey.key_id)) {
          setOneTimeReveal({
            keyId: normalizedKey.key_id,
            label: normalizedKey.label,
            plaintextKey: created.plaintext_key,
            revealed: false,
          });
        }
        context.notify(
          `Created router API key "${normalizedKey.label}".`,
          "ok"
        );
      } catch (err) {
        const { message } = toPlainError(
          err,
          "Unable to create router API key."
        );
        setRouterActionError(message);
        context.notify(message, "error");
      } finally {
        setCreatingKey(false);
      }
    },
    [
      context,
      creatingKey,
      newKeyLabel,
      onCreateRouterKey,
      oneTimeReveal,
      selectedModels,
    ]
  );

  const handleDismissOneTimeReveal = useCallback(() => {
    setOneTimeReveal((prev) => {
      if (prev) {
        dismissedRevealIdsRef.current.add(prev.keyId);
      }
      return null;
    });
  }, []);

  const handleConfirmRevokeKey = useCallback(async () => {
    if (!revokeTarget) return;
    const target = revokeTarget;
    if (revokingKeyIds.has(target.key_id)) return;

    setRouterActionError(null);

    setRevokingKeyIds((prev) => {
      const next = new Set(prev);
      next.add(target.key_id);
      return next;
    });
    setRevokeTarget(null);

    try {
      if (onRevokeRouterKey) {
        await Promise.resolve(onRevokeRouterKey(target.key_id));
      } else {
        await context.api.revokeRouterKey(target.key_id);
      }
      const updatedKeys = routerKeysRef.current.map((item) =>
        item.key_id === target.key_id ? { ...item, status: "revoked" } : item
      );
      routerKeysRef.current = updatedKeys;
      setRouterKeys(updatedKeys);
      if (selectedKeyIdRef.current === target.key_id) {
        scopeSaveOpRef.current += 1;
        const nextActiveKey =
          updatedKeys.find((item) => !isKeyRevoked(item)) ?? null;
        const nextId = nextActiveKey ? nextActiveKey.key_id : null;
        const nextAllowed = nextActiveKey
          ? normalizeModelSet(nextActiveKey.allowed_models)
          : [];
        selectedKeyIdRef.current = nextId;
        setSelectedKeyId(nextId);
        setBaselineModels(nextAllowed);
        setSelectedModels(nextAllowed);
      }
      setOneTimeReveal((prev) => {
        if (prev && prev.keyId === target.key_id) {
          dismissedRevealIdsRef.current.add(prev.keyId);
          return null;
        }
        return prev;
      });
      context.notify(`Revoked router API key "${target.label}".`, "ok");
    } catch (err) {
      const { message } = toPlainError(
        err,
        `Unable to revoke router API key "${target.label}".`
      );
      setRouterActionError(message);
      context.notify(message, "error");
    } finally {
      setRevokingKeyIds((prev) => {
        const next = new Set(prev);
        next.delete(target.key_id);
        return next;
      });
    }
  }, [context, onRevokeRouterKey, revokeTarget, revokingKeyIds]);

  const handleSaveMemoryDraft = useCallback(async () => {
    if (savingMemory || isMemoryLocked || memoryDraft === savedMemoryDraft) {
      return;
    }
    setMemoryError(null);
    setSavingMemory(true);
    try {
      if (onSaveMemoryDraft) {
        await Promise.resolve(
          onSaveMemoryDraft({
            bank_id: capabilities?.memory_bank_id,
            content: memoryDraft,
          })
        );
      } else {
        await context.api.updateMyMemory({
          bank_id: capabilities?.memory_bank_id,
          content: memoryDraft,
        });
      }
      setSavedMemoryDraft(memoryDraft);
      context.notify("Saved personal memory draft.", "ok");
    } catch (err) {
      const { message } = toPlainError(
        err,
        "Unable to save personal memory draft."
      );
      setMemoryError(message);
      context.notify(message, "error");
    } finally {
      setSavingMemory(false);
    }
  }, [
    capabilities?.memory_bank_id,
    context,
    isMemoryLocked,
    memoryDraft,
    onSaveMemoryDraft,
    savedMemoryDraft,
    savingMemory,
  ]);

  const handleCopy = useCallback(
    async (id: string, value: string, label: string) => {
      const ok = await copyTextToClipboard(value);
      if (ok) {
        setCopiedId(id);
        context.notify(`Copied ${label} to clipboard.`, "ok");
        window.setTimeout(() => {
          setCopiedId((current) => (current === id ? null : current));
        }, 2000);
      } else {
        context.notify(
          `Clipboard access unavailable; copy ${label} manually.`,
          "warn"
        );
      }
    },
    [context]
  );

  const handleTabKeyDown = useCallback(
    (event: KeyboardEvent<HTMLButtonElement>, index: number) => {
      let nextIndex: number | null = null;
      if (event.key === "ArrowRight" || event.key === "ArrowDown") {
        nextIndex = (index + 1) % TABS.length;
      } else if (event.key === "ArrowLeft" || event.key === "ArrowUp") {
        nextIndex = (index - 1 + TABS.length) % TABS.length;
      } else if (event.key === "Home") {
        nextIndex = 0;
      } else if (event.key === "End") {
        nextIndex = TABS.length - 1;
      }

      if (nextIndex !== null) {
        event.preventDefault();
        const nextTab = TABS[nextIndex].id;
        setActiveTab(nextTab);
        tabButtonRefs.current[nextTab]?.focus();
      }
    },
    []
  );

  // Derived CLI / Account values
  const rawDeviceLoginUrl =
    capabilities?.device_login?.url ?? capabilities?.device_login_url;
  const safeDeviceLoginUrl = isSafeCapabilityUrl(rawDeviceLoginUrl)
    ? rawDeviceLoginUrl
    : null;
  const safeCliDownloadUrl = isSafeCapabilityUrl(capabilities?.cli_download_url)
    ? capabilities?.cli_download_url ?? null
    : null;
  const safeAccountUrl = isSafeCapabilityUrl(capabilities?.account_url)
    ? capabilities?.account_url ?? null
    : null;

  const cliEnabled = Boolean(
    capabilities?.cli_enabled ??
      capabilities?.device_login?.enabled ??
      (safeDeviceLoginUrl || safeCliDownloadUrl)
  );
  const deviceLoginStatus =
    capabilities?.device_login?.status ??
    (cliEnabled ? "enabled" : "not configured");

  const identityUsername =
    context.session?.username ?? context.bench?.username ?? "operator";
  const identityRole = context.session?.role ?? context.bench?.role ?? "member";
  const identityPrincipal =
    context.session?.principal ?? context.bench?.principal;

  const benchOrigin = resolveBenchOrigin();
  const benchHost = resolveBenchHost(benchOrigin);
  const cliLoginSnippet = `anvil-bench init --origin ${benchOrigin}\nanvil-bench doctor`;
  const sshLoopbackSnippet = `ssh -L ${SYNTHETIC_LOOPBACK_ADDR}:${SYNTHETIC_LOOPBACK_ADDR} ${identityUsername}@${benchHost}\ncurl -fsS http://${SYNTHETIC_LOOPBACK_ADDR}/api/v1/me/capabilities`;

  const isMemoryDirty = memoryDraft !== savedMemoryDraft;

  const getTabId = (id: CapabilitiesTabId) => `${idPrefix}-tab-${id}`;
  const getPanelId = (id: CapabilitiesTabId) => `${idPrefix}-panel-${id}`;

  return (
    <div className="capabilities-workspace">
      <div className="ws-head">
        <div>
          <h1>Capabilities</h1>
          <p>
            Personal Router API keys, idle-protected memory review, CLI/SSH
            device login, and account security.
          </p>
        </div>
        <div className="ws-actions">
          <button
            type="button"
            className="btn btn-sm"
            onClick={() => void loadCapabilities()}
            disabled={loading}
            aria-busy={loading}
          >
            {loading ? "Refreshing…" : "Refresh"}
          </button>
        </div>
      </div>

      <div
        className="cap-subtabs"
        role="tablist"
        aria-label="Capabilities sections"
      >
        {TABS.map((tab, index) => {
          const isSelected = activeTab === tab.id;
          return (
            <button
              key={tab.id}
              ref={(el) => {
                tabButtonRefs.current[tab.id] = el;
              }}
              type="button"
              role="tab"
              id={getTabId(tab.id)}
              aria-selected={isSelected}
              aria-controls={getPanelId(tab.id)}
              tabIndex={isSelected ? 0 : -1}
              className={`cap-subtab${isSelected ? " active" : ""}`}
              onClick={() => setActiveTab(tab.id)}
              onKeyDown={(event) => handleTabKeyDown(event, index)}
            >
              <span>{tab.label}</span>
              {tab.id === "router" && !loading && !loadError && (
                <span className="tab-count tabular">{activeKeyCount}</span>
              )}
              {tab.id === "memory" && isMemoryLocked && (
                <span className="stamp stamp-amber">Locked</span>
              )}
            </button>
          );
        })}
      </div>

      <div className="ws-body">
        {loading && (
          <section className="card" aria-live="polite">
            <div className="card-head">
              <h2>Loading capabilities…</h2>
              <span className="stamp stamp-amber">Loading</span>
            </div>
            <p className="muted">
              Fetching your personal router keys, /v1/models catalog, memory
              enrollment, and CLI device-login status.
            </p>
          </section>
        )}

        {!loading && loadError && (
          <section className="card" role="alert">
            <div className="card-head">
              <h2>Capabilities unavailable</h2>
              <span
                className={
                  loadError.status === 403
                    ? "stamp stamp-red"
                    : "stamp stamp-amber"
                }
              >
                {loadError.status ? `HTTP ${loadError.status}` : "Unavailable"}
              </span>
            </div>
            <p className="muted">{loadError.message}</p>
            <div className="cap-actions">
              <button
                type="button"
                className="btn btn-primary"
                onClick={() => void loadCapabilities()}
              >
                Retry
              </button>
              <button
                type="button"
                className="btn"
                onClick={() => context.navigate("active")}
              >
                Back to Active Bench
              </button>
            </div>
          </section>
        )}

        {!loading && !loadError && (
          <>
            {/* Tab 1: Personal Router API Keys (NO admin approvals queue) */}
            {activeTab === "router" && (
              <div
                role="tabpanel"
                id={getPanelId("router")}
                aria-labelledby={getTabId("router")}
                className="cap-panel"
              >
                {routerActionError && (
                  <div className="inline-alert error" role="alert">
                    {routerActionError}
                  </div>
                )}

                {oneTimeReveal && (
                  <section
                    className="cap-reveal-card"
                    aria-label="One-time router API key reveal"
                  >
                    <div className="card-head">
                      <div>
                        <h2>One-time API key created: {oneTimeReveal.label}</h2>
                        <p className="muted">
                          Store this secret now. Once dismissed, it is removed
                          from memory and cannot be displayed again.
                        </p>
                      </div>
                      <span className="stamp stamp-amber">Shown once</span>
                    </div>
                    <div
                      className="cap-reveal-secret-box"
                      data-testid="one-time-key-value"
                    >
                      {oneTimeReveal.revealed
                        ? oneTimeReveal.plaintextKey
                        : maskSecret(oneTimeReveal.plaintextKey)}
                    </div>
                    <div className="cap-actions">
                      <button
                        type="button"
                        className="btn btn-sm"
                        aria-pressed={oneTimeReveal.revealed}
                        onClick={() =>
                          setOneTimeReveal((prev) =>
                            prev ? { ...prev, revealed: !prev.revealed } : null
                          )
                        }
                      >
                        {oneTimeReveal.revealed ? "Hide key" : "Reveal key"}
                      </button>
                      <button
                        type="button"
                        className="btn btn-sm"
                        onClick={() =>
                          void handleCopy(
                            `reveal-${oneTimeReveal.keyId}`,
                            oneTimeReveal.plaintextKey,
                            "router API key"
                          )
                        }
                      >
                        {copiedId === `reveal-${oneTimeReveal.keyId}`
                          ? "Copied"
                          : "Copy key"}
                      </button>
                      <button
                        type="button"
                        className="btn btn-primary btn-sm"
                        onClick={handleDismissOneTimeReveal}
                      >
                        Dismiss permanently
                      </button>
                    </div>
                  </section>
                )}

                <div className="cap-grid">
                  {/* /v1/models Allowlist & Dirty Tracking */}
                  <section className="card">
                    <div className="card-head">
                      <div>
                        <h2>Allowed /v1/models scope</h2>
                        <p className="muted">
                          {selectedKey
                            ? `Editing scope for "${selectedKey.label}" (${selectedKey.key_id}).`
                            : "Select models to scope your personal router API keys."}
                        </p>
                      </div>
                      <span
                        className={
                          isModelScopeDirty
                            ? "stamp stamp-amber"
                            : "stamp stamp-muted"
                        }
                      >
                        {isModelScopeDirty ? "Unsaved changes" : "Pristine"}
                      </span>
                    </div>

                    {availableModels.length === 0 ? (
                      <div className="cap-empty">
                        <h3>No /v1/models available</h3>
                        <p>
                          Your bench currently has no router models advertised.
                          Check back once an inference stack is attached.
                        </p>
                      </div>
                    ) : (
                      <>
                        <div className="cap-model-toolbar">
                          <div className="cap-model-search">
                            <label
                              htmlFor={`${idPrefix}-model-search`}
                              className="sr-only"
                            >
                              Search /v1/models
                            </label>
                            <input
                              id={`${idPrefix}-model-search`}
                              type="search"
                              className="input input-sm"
                              placeholder="Search /v1/models…"
                              value={modelSearch}
                              onChange={(event) =>
                                setModelSearch(event.target.value)
                              }
                            />
                          </div>
                          <button
                            type="button"
                            className="btn btn-sm"
                            onClick={handleSelectAllFiltered}
                            disabled={
                              filteredModels.length === 0 ||
                              isSelectedKeySavingScope
                            }
                          >
                            Select all
                          </button>
                          <button
                            type="button"
                            className="btn btn-sm"
                            onClick={handleClearFiltered}
                            disabled={
                              filteredModels.length === 0 ||
                              isSelectedKeySavingScope
                            }
                          >
                            Clear
                          </button>
                        </div>

                        {filteredModels.length === 0 ? (
                          <div className="cap-empty">
                            <h3>No models match "{modelSearch.trim()}"</h3>
                            <p>
                              Adjust or clear your filter to view available
                              /v1/models entries.
                            </p>
                            <div className="cap-actions">
                              <button
                                type="button"
                                className="btn btn-sm"
                                onClick={() => setModelSearch("")}
                              >
                                Reset search
                              </button>
                            </div>
                          </div>
                        ) : (
                          <ul
                            className="cap-model-list"
                            aria-label="Available /v1/models"
                          >
                            {filteredModels.map((model) => {
                              const checked = selectedModelSet.has(model);
                              return (
                                <li key={model} className="cap-model-item">
                                  <label className="cap-model-checkbox-label">
                                    <input
                                      type="checkbox"
                                      checked={checked}
                                      disabled={isSelectedKeySavingScope}
                                      onChange={() => handleToggleModel(model)}
                                    />
                                    <span>{model}</span>
                                  </label>
                                </li>
                              );
                            })}
                          </ul>
                        )}

                        <div className="cap-model-footer">
                          <span className="mono-muted tabular">
                            {selectedModels.length} of {availableModels.length}{" "}
                            selected
                          </span>
                          <button
                            type="button"
                            className="btn btn-primary"
                            onClick={() => void handleSaveModelScope()}
                            disabled={
                              !selectedKey ||
                              !isModelScopeDirty ||
                              isSelectedKeySavingScope
                            }
                            aria-busy={isSelectedKeySavingScope}
                          >
                            {isSelectedKeySavingScope
                              ? "Saving…"
                              : "Save model scope"}
                          </button>
                        </div>
                      </>
                    )}
                  </section>

                  {/* Create Personal Router Key + Personal Key List */}
                  <section className="card">
                    <div className="card-head">
                      <div>
                        <h2>Personal Router API Keys</h2>
                        <p className="muted">
                          Keys created here belong strictly to your personal
                          account and selected /v1/models scope.
                        </p>
                      </div>
                      <span className="stamp tabular">
                        {activeKeyCount} active
                      </span>
                    </div>

                    <form
                      className="cap-stack"
                      onSubmit={(event) => void handleCreateRouterKey(event)}
                    >
                      <div className="cap-field">
                        <label
                          htmlFor={`${idPrefix}-new-key-label`}
                          className="label"
                        >
                          New key label
                        </label>
                        <input
                          id={`${idPrefix}-new-key-label`}
                          type="text"
                          className="input"
                          placeholder="e.g. Local CLI workstation"
                          value={newKeyLabel}
                          onChange={(event) =>
                            setNewKeyLabel(event.target.value)
                          }
                          maxLength={64}
                        />
                      </div>
                      <div className="cap-actions">
                        <button
                          type="submit"
                          className="btn btn-primary"
                          disabled={
                            creatingKey ||
                            oneTimeReveal !== null ||
                            newKeyLabel.trim().length === 0 ||
                            selectedModels.length === 0
                          }
                          aria-busy={creatingKey}
                        >
                          {creatingKey ? "Creating…" : "Create API key"}
                        </button>
                      </div>
                      {oneTimeReveal !== null && (
                        <span className="hint">
                          Dismiss the current one-time key reveal above before
                          creating another key.
                        </span>
                      )}
                    </form>

                    {routerKeys.length === 0 ? (
                      <div className="cap-empty">
                        <h3>No personal router keys yet</h3>
                        <p>
                          Select one or more models from /v1/models and enter a
                          label above to create your first scoped key.
                        </p>
                      </div>
                    ) : (
                      <div className="cap-key-list">
                        {routerKeys.map((key) => {
                          const isRevoked = isKeyRevoked(key);
                          const isRevoking = revokingKeyIds.has(key.key_id);
                          const isSelected =
                            !isRevoked && key.key_id === selectedKeyId;
                          const normalizedModels = normalizeModelSet(
                            key.allowed_models
                          );
                          return (
                            <article
                              key={key.key_id}
                              className={`cap-key-card${
                                isSelected ? " is-selected" : ""
                              }`}
                            >
                              <div className="cap-row">
                                <h3 className="cap-key-title">{key.label}</h3>
                                <span
                                  className={
                                    isRevoked
                                      ? "stamp stamp-red"
                                      : "stamp"
                                  }
                                >
                                  {key.status || "unknown"}
                                </span>
                              </div>
                              <div className="cap-key-meta">
                                <span>{key.key_id}</span>
                                <span>
                                  {normalizedModels.length} model
                                  {normalizedModels.length === 1 ? "" : "s"}
                                </span>
                                <span>
                                  Created {formatTimestamp(key.created_at)}
                                </span>
                                <span>
                                  Last used {formatTimestamp(key.last_used_at)}
                                </span>
                              </div>
                              {normalizedModels.length > 0 && (
                                <div className="chip-list">
                                  {normalizedModels.map((model) => (
                                    <span key={model} className="chip">
                                      {model}
                                    </span>
                                  ))}
                                </div>
                              )}
                              <div className="cap-actions">
                                {!isRevoked && (
                                  <button
                                    type="button"
                                    className="btn btn-sm"
                                    onClick={() =>
                                      handleSelectKeyForEditing(key)
                                    }
                                    disabled={isRevoking || anyScopeSaving}
                                    aria-label={`Edit model scope for ${key.label}`}
                                  >
                                    {isSelected
                                      ? "Editing scope"
                                      : "Edit scope"}
                                  </button>
                                )}
                                {!isRevoked && (
                                  <button
                                    type="button"
                                    className="btn btn-danger-outline btn-sm"
                                    onClick={() => setRevokeTarget(key)}
                                    disabled={
                                      isRevoking ||
                                      savingScopeKeyIds.has(key.key_id)
                                    }
                                    aria-busy={isRevoking}
                                    aria-label={`Revoke router key ${key.label}`}
                                  >
                                    {isRevoking ? "Revoking…" : "Revoke"}
                                  </button>
                                )}
                              </div>
                            </article>
                          );
                        })}
                      </div>
                    )}
                  </section>
                </div>
              </div>
            )}

            {/* Tab 2: Personal Memory with Idle & Visibility Blur-Lock */}
            {activeTab === "memory" && (
              <div
                role="tabpanel"
                id={getPanelId("memory")}
                aria-labelledby={getTabId("memory")}
                className="cap-panel"
              >
                <section className="card">
                  <div className="card-head">
                    <div>
                      <h2>Personal Memory Review</h2>
                      <p className="muted">
                        Drafts stay preserved locally if you switch browser tabs
                        or if the idle blur-lock activates.
                      </p>
                    </div>
                    <div className="cap-actions">
                      <span
                        className={
                          capabilities?.memory_enrolled
                            ? "stamp"
                            : "stamp stamp-amber"
                        }
                      >
                        {capabilities?.memory_enrolled
                          ? "Enrolled"
                          : "Not enrolled"}
                      </span>
                      {capabilities?.memory_bank_id && (
                        <span className="chip tabular">
                          {capabilities.memory_bank_id}
                        </span>
                      )}
                      {!isMemoryLocked && (
                        <button
                          type="button"
                          className="btn btn-sm"
                          onClick={() => {
                            setIsMemoryLocked(true);
                            setMemoryLockReason("manual");
                          }}
                        >
                          Lock now
                        </button>
                      )}
                    </div>
                  </div>

                  {memoryError && (
                    <div className="inline-alert error" role="alert">
                      {memoryError}
                    </div>
                  )}

                  <div className="cap-memory-stage">
                    <div
                      className={`cap-memory-protected${
                        isMemoryLocked ? " is-blurred" : ""
                      }`}
                      aria-hidden={isMemoryLocked ? "true" : undefined}
                      inert={isMemoryLocked ? true : undefined}
                      onPointerDown={bumpMemoryActivity}
                      onKeyDown={bumpMemoryActivity}
                    >
                      <div className="cap-field">
                        <label
                          htmlFor={`${idPrefix}-memory-draft`}
                          className="label"
                        >
                          Memory review draft
                        </label>
                        <textarea
                          id={`${idPrefix}-memory-draft`}
                          className="textarea cap-memory-textarea"
                          placeholder="Review or edit personal memory notes…"
                          value={memoryDraft}
                          onChange={(event) => {
                            setMemoryDraft(event.target.value);
                            bumpMemoryActivity();
                          }}
                        />
                        <span className="hint tabular">
                          {memoryDraft.length} characters · Auto-blur timeout{" "}
                          {Math.round(memoryIdleTimeoutMs / 1000)}s
                        </span>
                      </div>

                      <div className="cap-row">
                        <span
                          className={
                            isMemoryDirty
                              ? "stamp stamp-amber"
                              : "stamp stamp-muted"
                          }
                        >
                          {isMemoryDirty ? "Unsaved draft" : "Saved"}
                        </span>
                        <button
                          type="button"
                          className="btn btn-primary"
                          onClick={() => void handleSaveMemoryDraft()}
                          disabled={
                            !isMemoryDirty || savingMemory || isMemoryLocked
                          }
                          aria-busy={savingMemory}
                        >
                          {savingMemory ? "Saving…" : "Save draft"}
                        </button>
                      </div>
                    </div>

                    {isMemoryLocked && (
                      <div
                        className="cap-memory-lock-overlay"
                        role="region"
                        aria-label="Memory review blur-lock"
                      >
                        <div className="cap-memory-lock-box">
                          <span className="stamp stamp-amber">Blur-locked</span>
                          <h3>Memory review locked</h3>
                          <p>
                            {memoryLockReason === "visibility"
                              ? "Locked automatically when you switched away from this tab."
                              : memoryLockReason === "idle"
                                ? "Locked automatically after inactivity."
                                : "Locked manually for privacy."}{" "}
                            Your unsaved draft edits are preserved intact and
                            will restore verbatim when you unlock.
                          </p>
                          <button
                            type="button"
                            className="btn btn-primary"
                            onClick={() => {
                              setIsMemoryLocked(false);
                              setMemoryLockReason(null);
                              setMemoryActivityTick((tick) => tick + 1);
                            }}
                          >
                            Unlock
                          </button>
                        </div>
                      </div>
                    )}
                  </div>
                </section>
              </div>
            )}

            {/* Tab 3: CLI / SSH */}
            {activeTab === "cli" && (
              <div
                role="tabpanel"
                id={getPanelId("cli")}
                aria-labelledby={getTabId("cli")}
                className="cap-panel"
              >
                <section className="card">
                  <div className="card-head">
                    <div>
                      <h2>CLI &amp; SSH Device Login</h2>
                      <p className="muted">
                        Connect local terminal tools to your Anvil Bench over
                        device login or a loopback SSH tunnel.
                      </p>
                    </div>
                    <span
                      className={
                        cliEnabled ? "stamp" : "stamp stamp-amber"
                      }
                    >
                      Device login: {deviceLoginStatus}
                    </span>
                  </div>

                  <div className="cap-snippet">
                    <div className="cap-snippet-head">
                      <span className="cap-snippet-label">
                        CLI device login
                      </span>
                      <button
                        type="button"
                        className="btn btn-sm"
                        onClick={() =>
                          void handleCopy(
                            "cli-login",
                            cliLoginSnippet,
                            "CLI login command"
                          )
                        }
                      >
                        {copiedId === "cli-login" ? "Copied" : "Copy command"}
                      </button>
                    </div>
                    <pre className="cap-code-block">{cliLoginSnippet}</pre>
                  </div>

                  <div className="cap-snippet">
                    <div className="cap-snippet-head">
                      <span className="cap-snippet-label">
                        Loopback SSH tunnel (127.0.0.1)
                      </span>
                      <button
                        type="button"
                        className="btn btn-sm"
                        onClick={() =>
                          void handleCopy(
                            "ssh-loopback",
                            sshLoopbackSnippet,
                            "SSH loopback snippet"
                          )
                        }
                      >
                        {copiedId === "ssh-loopback"
                          ? "Copied"
                          : "Copy snippet"}
                      </button>
                    </div>
                    <pre className="cap-code-block">{sshLoopbackSnippet}</pre>
                  </div>

                  <div className="cap-actions">
                    {safeDeviceLoginUrl && (
                      <a
                        href={safeDeviceLoginUrl}
                        className="btn btn-primary cap-link-btn"
                        target={
                          isExternalHttpsUrl(safeDeviceLoginUrl)
                            ? "_blank"
                            : undefined
                        }
                        rel={
                          isExternalHttpsUrl(safeDeviceLoginUrl)
                            ? "noopener noreferrer"
                            : undefined
                        }
                      >
                        Open device login
                        {isExternalHttpsUrl(safeDeviceLoginUrl) ? " ↗" : ""}
                      </a>
                    )}
                    {safeCliDownloadUrl && (
                      <a
                        href={safeCliDownloadUrl}
                        className="btn cap-link-btn"
                        target={
                          isExternalHttpsUrl(safeCliDownloadUrl)
                            ? "_blank"
                            : undefined
                        }
                        rel={
                          isExternalHttpsUrl(safeCliDownloadUrl)
                            ? "noopener noreferrer"
                            : undefined
                        }
                      >
                        Download CLI release
                        {isExternalHttpsUrl(safeCliDownloadUrl) ? " ↗" : ""}
                      </a>
                    )}
                  </div>
                </section>
              </div>
            )}

            {/* Tab 4: Account & Security */}
            {activeTab === "account" && (
              <div
                role="tabpanel"
                id={getPanelId("account")}
                aria-labelledby={getTabId("account")}
                className="cap-panel"
              >
                <div className="cap-grid">
                  <section className="card">
                    <div className="card-head">
                      <h2>Identity Summary</h2>
                      <span
                        className={
                          identityRole === "admin"
                            ? "stamp stamp-red"
                            : "stamp stamp-cobalt"
                        }
                      >
                        {identityRole}
                      </span>
                    </div>

                    <dl className="cap-kv-list">
                      <dt>Username</dt>
                      <dd className="mono">@{identityUsername}</dd>
                      <dt>Role</dt>
                      <dd>{identityRole}</dd>
                      <dt>Principal prefix</dt>
                      <dd className="mono tabular">
                        {formatPrincipalPrefix(identityPrincipal)}
                      </dd>
                      <dt>Session expires</dt>
                      <dd className="mono tabular">
                        {formatTimestamp(context.session?.expires_at)}
                      </dd>
                    </dl>
                  </section>

                  <section className="card">
                    <div className="card-head">
                      <h2>Account &amp; Password Security</h2>
                      <span className="stamp stamp-muted">SSO</span>
                    </div>
                    <p className="muted">
                      Manage your password, passkeys, and two-factor
                      authentication through your configured identity provider.
                    </p>
                    {safeAccountUrl ? (
                      <div className="cap-actions">
                        <a
                          href={safeAccountUrl}
                          className="btn btn-primary cap-link-btn"
                          target={
                            isExternalHttpsUrl(safeAccountUrl)
                              ? "_blank"
                              : undefined
                          }
                          rel={
                            isExternalHttpsUrl(safeAccountUrl)
                              ? "noopener noreferrer"
                              : undefined
                          }
                        >
                          Manage password &amp; passkeys
                          {isExternalHttpsUrl(safeAccountUrl) ? " ↗" : ""}
                        </a>
                      </div>
                    ) : (
                      <div className="inline-alert warn">
                        Account security portal link is not configured or failed
                        same-origin/HTTPS URL validation.
                      </div>
                    )}
                  </section>
                </div>
              </div>
            )}
          </>
        )}
      </div>

      {/* Native <dialog> Confirmation for Router API Key Revocation */}
      <dialog
        ref={revokeDialogRef}
        className="dialog dialog-sm"
        aria-labelledby={`${idPrefix}-revoke-title`}
        onCancel={(event) => {
          event.preventDefault();
          setRevokeTarget(null);
        }}
      >
        <div className="dialog-shell">
          <div className="dialog-head">
            <h2 id={`${idPrefix}-revoke-title`}>Revoke router API key</h2>
          </div>
          <div className="dialog-body">
            {revokeTarget && (
              <>
                <p className="muted">
                  Revoking <strong>{revokeTarget.label}</strong> (
                  <code className="mono">{revokeTarget.key_id}</code>)
                  immediately invalidates all requests using this key. This
                  action cannot be undone.
                </p>
              </>
            )}
          </div>
          <div className="dialog-foot">
            <button
              type="button"
              className="btn"
              onClick={() => setRevokeTarget(null)}
            >
              Cancel
            </button>
            <button
              type="button"
              className="btn btn-danger"
              onClick={() => void handleConfirmRevokeKey()}
            >
              Revoke key
            </button>
          </div>
        </div>
      </dialog>
    </div>
  );
}

export default Capabilities;
