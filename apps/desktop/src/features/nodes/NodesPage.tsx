import { useState } from "react";
import { useI18n } from "../../i18n";
import { host, type NodeView } from "../../ipc";
import { useAction, useRemote } from "../../hooks";
import { useWorkspace } from "../../workspace";
import {
  formatBytes,
  formatTime,
  nodeStatus,
  nodeTone,
  notReadyText,
  roleText,
  type NodeStatus,
} from "../../format";
import {
  Button,
  Card,
  ErrorText,
  PageHeader,
  StaleBanner,
  StatusBadge,
  UpdatedAt,
} from "../../ui/controls";
import { AddDeviceDialog } from "./AddDeviceDialog";

type Filter = "all" | "ready" | "paused" | "offline";

function matches(f: Filter, s: NodeStatus): boolean {
  switch (f) {
    case "all":
      return true;
    case "ready":
      return s === "ready" || s === "running";
    case "paused":
      return s === "paused" || s === "no_slots";
    case "offline":
      return s === "offline" || s === "never_connected";
  }
}

export function NodesPage() {
  const { t } = useI18n();
  const ws = useWorkspace();
  const [filter, setFilter] = useState<Filter>("all");
  const [adding, setAdding] = useState(false);
  const nodes = ws.nodes;
  const list = nodes.data?.nodes ?? [];
  const statuses = list.map((n) => [n, nodeStatus(n)] as const);
  const count = (f: Filter) => statuses.filter(([, s]) => matches(f, s)).length;
  const shown = statuses.filter(([, s]) => matches(filter, s));

  const filters: { id: Filter; label: string }[] = [
    { id: "all", label: t("nodes.filterAll", { n: count("all") }) },
    { id: "ready", label: t("nodes.filterReady", { n: count("ready") }) },
    { id: "paused", label: t("nodes.filterPaused", { n: count("paused") }) },
    { id: "offline", label: t("nodes.filterOffline", { n: count("offline") }) },
  ];

  return (
    <div className="page">
      <PageHeader
        title={t("nodes.title")}
        action={
          ws.isOwner ? (
            <Button kind="primary" icon="plus" onClick={() => setAdding(true)}>
              {t("nodes.addDevice")}
            </Button>
          ) : undefined
        }
      >
        <div className="toolbar">
          <div className="tabs" role="radiogroup" aria-label={t("nodes.filterLabel")}>
            {filters.map((f) => (
              <button
                key={f.id}
                type="button"
                role="radio"
                aria-checked={filter === f.id}
                className={`tab ${filter === f.id ? "active" : ""}`}
                onClick={() => setFilter(f.id)}
              >
                {f.label}
              </button>
            ))}
          </div>
          <div className="row gap">
            <UpdatedAt at={nodes.updatedAt} />
            <Button icon="refresh" disabled={nodes.loading} onClick={() => void nodes.reload()}>
              {t("common.refresh")}
            </Button>
          </div>
        </div>
      </PageHeader>

      <StaleBanner error={nodes.error} updatedAt={nodes.updatedAt} onRetry={() => void nodes.reload()} />

      {ws.isOwner && <Enrollments />}

      {nodes.data && list.length === 0 && <p className="empty">{t("nodes.empty")}</p>}
      {list.length > 0 && shown.length === 0 && <p className="empty">{t("nodes.emptyFiltered")}</p>}
      <div className="cards">
        {shown.map(([n, s]) => (
          <NodeCard key={n.id} node={n} status={s} isSelf={n.id === ws.identity.device_id} />
        ))}
      </div>

      {ws.isOwner && (
        <AddDeviceDialog
          open={adding}
          onClose={() => setAdding(false)}
          localOnly={isLocalOnly(ws.identity.addresses)}
        />
      )}
    </div>
  );
}

function isLocalOnly(addresses: string[]): boolean {
  return (
    addresses.length > 0 &&
    addresses.every((a) => a.startsWith("127.") || a.startsWith("localhost") || a.startsWith("[::1]"))
  );
}

function NodeCard({ node: n, status, isSelf }: { node: NodeView; status: NodeStatus; isSelf: boolean }) {
  const { t, lang } = useI18n();
  const [open, setOpen] = useState(false);
  const c = n.capabilities;
  const free = Math.max(0, n.slots - n.active_leases);
  return (
    <Card className="node-card">
      <div className="node-head">
        <div className="node-title">
          <strong className="selectable">{n.name}</strong>
          {isSelf && <span className="pill">{t("nodes.thisDevice")}</span>}
        </div>
        <StatusBadge tone={nodeTone(status)} text={t(`nodes.status.${status}`)} />
      </div>
      <div className="node-metrics">
        <span>{c ? `${c.os} · ${c.arch}` : t("common.notProvided")}</span>
        <span className="num">{t("nodes.slots", { busy: n.active_leases, total: n.slots })}</span>
        <span>
          {c?.cpu_logical != null ? t("nodes.cpu", { n: c.cpu_logical }) : `CPU ${t("common.notProvided")}`}
        </span>
        <span className="num">{t("nodes.memFree", { v: formatBytes(c?.memory_available_bytes, t) })}</span>
      </div>
      <div className="muted small">
        {t("nodes.lastSeen", { time: formatTime(n.last_seen, lang, t) })}
        {!n.online && c && ` · ${t("nodes.sampledAt", { time: formatTime(c.sampled_at, lang, t) })}`}
      </div>
      {n.not_ready.length > 0 && (
        <div className="small warn-text">
          {t("nodes.notReady", { reasons: n.not_ready.map((r) => notReadyText(r, t)).join("、") })}
        </div>
      )}
      <button
        type="button"
        className="link-btn small"
        aria-expanded={open}
        onClick={() => setOpen((o) => !o)}
      >
        {t("common.details")}
      </button>
      {open && (
        <ul className="detail-list small">
          <li className="mono selectable">ID {n.id}</li>
          <li>
            {t("settings.roles")}: {roleText(n.roles, t)}
          </li>
          <li className="num">{t("nodes.freeSlots", { n: free })}</li>
          <li className="num">{t("nodes.memTotal", { v: formatBytes(c?.memory_total_bytes, t) })}</li>
          <li className="num">{t("nodes.scratch", { v: formatBytes(c?.scratch_available_bytes, t) })}</li>
          <li>{t("nodes.isolation", { v: c?.isolation ?? t("common.notProvided") })}</li>
          <li className="mono">
            {t("nodes.templates", { v: c ? c.templates.join(", ") : t("common.notProvided") })}
          </li>
          <li>{t("nodes.agent", { v: c?.agent_version ?? t("common.notProvided") })}</li>
        </ul>
      )}
    </Card>
  );
}

function Enrollments() {
  const { t, lang } = useI18n();
  const ws = useWorkspace();
  const list = useRemote(host.listEnrollments, [ws.tick], 5_000);
  const action = useAction();
  const [notice, setNotice] = useState<string>();
  const pending = (list.data ?? []).filter((e) => e.state === "pending");
  if (!list.data && !list.error) return null;
  if (list.data && pending.length === 0 && !notice) return null;

  return (
    <Card className="enrollments">
      <h2>{t("enroll.title")}</h2>
      {list.error && <ErrorText error={list.error} />}
      {notice && <p className="small ok-text" role="status">{notice}</p>}
      {pending.length === 0 ? (
        <p className="muted small">{t("enroll.empty")}</p>
      ) : (
        <>
          <p className="muted small">{t("enroll.checkHint")}</p>
          <ul className="plain-list">
            {pending.map((e) => (
              <li key={e.enrollment_id} className="enroll-row">
                <div className="grow">
                  <strong className="selectable">{e.device_name}</strong>
                  <div className="code mono selectable">{t("enroll.code", { code: e.verification_code })}</div>
                  <div className="muted small">
                    {t("enroll.since", { time: formatTime(e.created_at, lang, t) })} ·{" "}
                    {t("enroll.maxRoles", { roles: roleText(e.max_roles, t) })}
                  </div>
                </div>
                <div className="row gap">
                  <Button
                    kind="danger"
                    disabled={action.busy}
                    onClick={() =>
                      void action.run(async () => {
                        await host.rejectEnrollment(e.enrollment_id);
                        setNotice(t("enroll.rejected", { name: e.device_name }));
                        await list.reload();
                      })
                    }
                  >
                    {t("enroll.reject")}
                  </Button>
                  <Button
                    kind="primary"
                    disabled={action.busy}
                    onClick={() =>
                      void action.run(async () => {
                        await host.approveEnrollment(e.enrollment_id);
                        setNotice(t("enroll.approved", { name: e.device_name }));
                        await list.reload();
                        await ws.nodes.reload();
                      })
                    }
                  >
                    {t("enroll.approve")}
                  </Button>
                </div>
              </li>
            ))}
          </ul>
        </>
      )}
      <ErrorText error={action.error} />
    </Card>
  );
}
