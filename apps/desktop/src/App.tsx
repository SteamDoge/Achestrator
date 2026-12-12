import { useCallback, useEffect, useMemo, useState } from "react";
import { I18nContext, initialLang, makeT, saveLang, useI18n, type Lang } from "./i18n";
import { host, toHostError, type HostInfo, type LocalStatus } from "./ipc";
import { useAction, useRemote } from "./hooks";
import { WorkspaceContext, useWorkspace, type Workspace } from "./workspace";
import { Button, ErrorText } from "./ui/controls";
import { Icon, type IconName } from "./ui/Icon";
import { Onboarding } from "./features/onboarding/Onboarding";
import { NodesPage } from "./features/nodes/NodesPage";
import { JobsPage } from "./features/jobs/JobsPage";
import { SettingsPage } from "./features/settings/SettingsPage";

type Page = "nodes" | "jobs" | "settings";

export function App() {
  const [lang, setLangState] = useState<Lang>(initialLang);
  const i18n = useMemo(
    () => ({
      lang,
      t: makeT(lang),
      setLang: (l: Lang) => {
        saveLang(l);
        setLangState(l);
      },
    }),
    [lang],
  );
  useEffect(() => {
    document.documentElement.lang = lang;
  }, [lang]);

  return (
    <I18nContext.Provider value={i18n}>
      <Root />
    </I18nContext.Provider>
  );
}

function Root() {
  const { t } = useI18n();
  const hostInfo = useRemote(host.hostInfo, []);
  const status = useRemote(host.localStatus, [], 15_000);

  if (!status.data) {
    return (
      <div className="center-screen">
        {status.error ? (
          <div className="card narrow">
            <ErrorText error={status.error} />
            {hostInfo.data && !hostInfo.data.ache_d && (
              <p className="small">{t("settings.acheDMissing")}</p>
            )}
            <Button icon="refresh" onClick={() => void status.reload()}>
              {t("common.retry")}
            </Button>
          </div>
        ) : (
          <p className="muted">{t("common.loading")}</p>
        )}
      </div>
    );
  }

  if (!status.data.identity) {
    return <Onboarding status={status.data} onChanged={status.reload} />;
  }
  return <Shell host={hostInfo.data} status={status.data} reloadStatus={status.reload} />;
}

const sleep = (ms: number) => new Promise((r) => window.setTimeout(r, ms));

/** Long-polls `/v1/events` and bumps a counter on every batch; snapshots stay the truth. */
function useEventTick(): number {
  const [tick, setTick] = useState(0);
  useEffect(() => {
    let stopped = false;
    void (async () => {
      let cursor: number | null = null;
      while (!stopped) {
        try {
          if (cursor === null) cursor = (await host.listJobs(1)).event_cursor;
          const page = await host.waitEvents(cursor, 20_000);
          if (stopped) break;
          if (page.events.length > 0) setTick((x) => x + 1);
          cursor = page.next_cursor;
        } catch (e) {
          if (toHostError(e).code === "cursor_expired") {
            cursor = null;
            setTick((x) => x + 1);
            continue;
          }
          await sleep(5_000);
        }
      }
    })();
    return () => {
      stopped = true;
    };
  }, []);
  return tick;
}

function Shell({
  host: hostInfo,
  status,
  reloadStatus,
}: {
  host: HostInfo | undefined;
  status: LocalStatus;
  reloadStatus: () => Promise<void>;
}) {
  const { t } = useI18n();
  const [page, setPage] = useState<Page>("nodes");
  const tick = useEventTick();
  const nodes = useRemote(host.listNodes, [tick], 10_000);
  const identity = status.identity!;
  const nodeData = nodes.data;
  const nodeName = useCallback(
    (id: string) =>
      nodeData?.nodes.find((n) => n.id === id)?.name ??
      (id === identity.device_id ? identity.device_name : undefined),
    [nodeData, identity],
  );
  const ws: Workspace = {
    host: hostInfo,
    status,
    identity,
    isOwner: identity.roles.includes("owner"),
    nodes,
    tick,
    nodeName,
    reloadStatus,
  };

  const items: { id: Page; icon: IconName; label: string }[] = [
    { id: "nodes", icon: "nodes", label: t("nav.nodes") },
    { id: "jobs", icon: "jobs", label: t("nav.jobs") },
  ];

  return (
    <WorkspaceContext.Provider value={ws}>
      <div className="shell">
        <nav className="sidebar" aria-label={t("nav.main")}>
          <div className="ws-name" title={identity.workspace_name}>
            {identity.workspace_name}
          </div>
          <ul>
            {items.map((it) => (
              <li key={it.id}>
                <NavButton
                  icon={it.icon}
                  label={it.label}
                  active={page === it.id}
                  onClick={() => setPage(it.id)}
                />
              </li>
            ))}
          </ul>
          <div className="sidebar-bottom">
            <ServiceIndicator />
            <NavButton
              icon="settings"
              label={t("nav.settings")}
              active={page === "settings"}
              onClick={() => setPage("settings")}
            />
          </div>
        </nav>
        <main className="content">
          {page === "nodes" && <NodesPage />}
          {page === "jobs" && <JobsPage />}
          {page === "settings" && <SettingsPage />}
        </main>
      </div>
    </WorkspaceContext.Provider>
  );
}

function NavButton({
  icon,
  label,
  active,
  onClick,
}: {
  icon: IconName;
  label: string;
  active: boolean;
  onClick: () => void;
}) {
  return (
    <button
      type="button"
      className={`nav-btn ${active ? "active" : ""}`}
      aria-current={active ? "page" : undefined}
      onClick={onClick}
    >
      <Icon name={icon} size={18} />
      <span>{label}</span>
    </button>
  );
}

/** Compact service state in the sidebar with a start button when stopped. */
function ServiceIndicator() {
  const { t } = useI18n();
  const ws = useWorkspace();
  const start = useAction();
  if (ws.status.service_running) {
    return (
      <div className="svc svc-on small">
        <Icon name="dot" size={10} />
        <span>
          {t("settings.service")}: {t("settings.serviceRunning")}
        </span>
      </div>
    );
  }
  return (
    <div className="svc svc-off small">
      <span>{t("conn.serviceStopped")}</span>
      <Button
        icon="play"
        disabled={start.busy}
        onClick={() =>
          void start.run(async () => {
            await host.startService();
            await ws.reloadStatus();
          })
        }
      >
        {start.busy ? t("conn.starting") : t("conn.startService")}
      </Button>
      <ErrorText error={start.error} />
    </div>
  );
}
