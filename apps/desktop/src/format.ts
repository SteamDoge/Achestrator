// Pure mapping from wire data to display text. No React here so it is unit-testable.
import { hasKey, type Lang, type MessageKey, type T } from "./i18n";
import type {
  HostError,
  JobState,
  JobSummary,
  NodeView,
  Placement,
  Role,
  ShardState,
} from "./ipc";

export type NodeStatus =
  | "ready"
  | "running"
  | "busy"
  | "paused"
  | "offline"
  | "never_connected"
  | "no_slots";

/** One headline status per node, in priority order: reachability, pause, capacity, activity. */
export function nodeStatus(n: NodeView): NodeStatus {
  if (!n.online) return n.last_seen ? "offline" : "never_connected";
  if (!n.accepting) return "paused";
  if (n.slots === 0) return "no_slots";
  if (n.active_leases >= n.slots) return "busy";
  if (n.active_leases > 0) return "running";
  return "ready";
}

/** Tone used for the status icon/colour; the text label always accompanies it. */
export type Tone = "ok" | "busy" | "warn" | "bad" | "muted";

export function nodeTone(s: NodeStatus): Tone {
  switch (s) {
    case "ready":
      return "ok";
    case "running":
    case "busy":
      return "busy";
    case "paused":
    case "no_slots":
      return "warn";
    case "offline":
      return "bad";
    case "never_connected":
      return "muted";
  }
}

export function jobTone(s: JobState | ShardState): Tone {
  switch (s) {
    case "succeeded":
      return "ok";
    case "running":
    case "leased":
      return "busy";
    case "queued":
      return "muted";
    case "cancelling":
    case "cancelled":
      return "warn";
    case "failed":
      return "bad";
  }
}

export function notReadyText(code: string, t: T): string {
  const key = `notReady.${code}`;
  return hasKey(key) ? t(key) : t("notReady.unknown", { code });
}

/**
 * Turns a coordinator waiting reason (`code` or `code:node_id`) into a sentence with the node's
 * display name. Unknown node ids fall back to the id itself.
 */
export function waitingReasonText(
  reason: string,
  nodeName: (id: string) => string | undefined,
  t: T,
): string {
  const i = reason.indexOf(":");
  const code = i === -1 ? reason : reason.slice(0, i);
  const node = i === -1 ? undefined : reason.slice(i + 1);
  const key = `reason.${code}`;
  if (!hasKey(key)) return t("reason.unknown", { code: reason });
  if (node === undefined) return t(key);
  return t(key, { name: nodeName(node) ?? node });
}

export function placementText(
  p: Placement,
  nodeName: (id: string) => string | undefined,
  t: T,
): string {
  switch (p.mode) {
    case "auto":
      return t("jobs.placement.auto");
    case "pinned":
      return t("jobs.placement.pinned", { name: nodeName(p.node) ?? p.node });
    case "pool":
      return t("jobs.placement.pool", {
        names: p.nodes.map((n) => nodeName(n) ?? n).join(", "),
      });
  }
}

/** Placement for the new-job form; `null` while the chosen mode lacks a target. */
export function buildPlacement(
  mode: Placement["mode"],
  pinned: string,
  pool: string[],
): Placement | null {
  switch (mode) {
    case "auto":
      return { mode: "auto" };
    case "pinned":
      return pinned ? { mode: "pinned", node: pinned } : null;
    case "pool":
      return pool.length > 0 ? { mode: "pool", nodes: [...new Set(pool)] } : null;
  }
}

export function totalShards(j: Pick<JobSummary, "counts">): number {
  const c = j.counts;
  return c.queued + c.active + c.succeeded + c.failed + c.cancelled;
}

/** "7/10": succeeded shards over all shards. */
export function progressText(j: Pick<JobSummary, "counts">): string {
  return `${j.counts.succeeded}/${totalShards(j)}`;
}

export function roleText(roles: Role[], t: T): string {
  // `owner` implies `manage`; show the strongest management role only.
  const shown = roles.includes("owner") ? roles.filter((r) => r !== "manage") : roles;
  return shown.map((r) => t(`role.${r}`)).join(" · ");
}

const UNITS = ["B", "KiB", "MiB", "GiB", "TiB"];

/** Binary units; `null`/`undefined` means the node did not report the value. */
export function formatBytes(n: number | null | undefined, t: T): string {
  if (n === null || n === undefined || !Number.isFinite(n) || n < 0) return t("common.notProvided");
  let v = n;
  let u = 0;
  while (v >= 1024 && u < UNITS.length - 1) {
    v /= 1024;
    u += 1;
  }
  return u === 0 ? `${v} B` : `${v.toFixed(1)} ${UNITS[u]}`;
}

/** Local date-time for an RFC 3339 string or unix seconds; `null` → "never". */
export function formatTime(v: string | number | null | undefined, lang: Lang, t: T): string {
  if (v === null || v === undefined || v === "") return t("common.never");
  const d = typeof v === "number" ? new Date(v * 1000) : new Date(v);
  if (Number.isNaN(d.getTime())) return String(v);
  return d.toLocaleString(lang, {
    year: "numeric",
    month: "2-digit",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  });
}

/** Translated headline for a host error; the raw message is shown separately as detail. */
export function errorTitle(e: HostError, t: T): string {
  const key = `error.${e.code}`;
  return hasKey(key) ? t(key as MessageKey) : t("error.generic");
}

export function shortId(id: string): string {
  return id.length > 14 ? `${id.slice(0, 14)}…` : id;
}
