import { useState } from "react";
import { LANGS, useI18n, type Lang } from "../../i18n";
import { host, type PrincipalView } from "../../ipc";
import { useAction, useRemote } from "../../hooks";
import { useWorkspace } from "../../workspace";
import { formatBytes, formatTime, roleText } from "../../format";
import {
  Button,
  Card,
  ConfirmDialog,
  ErrorText,
  KV,
  PageHeader,
  StaleBanner,
  StatusBadge,
} from "../../ui/controls";

export function SettingsPage() {
  const { t } = useI18n();
  return (
    <div className="page">
      <PageHeader title={t("settings.title")} />
      <ThisDevice />
      <Service />
      <WorkerPolicyCard />
      <Devices />
      <General />
    </div>
  );
}

function ThisDevice() {
  const { t, lang } = useI18n();
  const ws = useWorkspace();
  const id = ws.identity;
  const info = ws.status.info;
  return (
    <Card>
      <h2>{t("settings.device")}</h2>
      <dl className="kv-list">
        <KV k={t("settings.deviceName")} v={id.device_name} />
        <KV k={t("settings.deviceId")} v={id.device_id} mono />
        <KV k={t("settings.workspace")} v={`${id.workspace_name} (${id.workspace_id})`} />
        <KV k={t("settings.roles")} v={roleText(id.roles, t)} />
        <KV k={t("settings.certExpiry")} v={formatTime(id.cert_not_after, lang, t)} />
        <KV k={t("settings.caFingerprint")} v={id.ca_fingerprint} mono />
        <KV
          k={t("settings.coordinator")}
          v={`${id.addresses.join(", ")}${ws.status.hosts_coordinator ? ` · ${t("settings.hostsCoordinator")}` : ""}`}
          mono
        />
        {info && (
          <KV
            k={t("settings.workspace")}
            v={t("settings.storage", {
              used: formatBytes(info.limits.workspace_used_bytes, t),
              quota: formatBytes(info.limits.workspace_quota_bytes, t),
            })}
          />
        )}
        <KV k={t("settings.stateDir")} v={ws.status.home} mono />
      </dl>
    </Card>
  );
}

function Service() {
  const { t } = useI18n();
  const ws = useWorkspace();
  const start = useAction();
  const running = ws.status.service_running;
  return (
    <Card>
      <div className="row between">
        <h2>{t("settings.service")}</h2>
        <StatusBadge
          tone={running ? "ok" : "bad"}
          text={running ? t("settings.serviceRunning") : t("settings.serviceStopped")}
        />
      </div>
      <p className="muted small">{t("settings.serviceHint")}</p>
      {!ws.status.coordinator_reachable && ws.status.coordinator_error && (
        <ErrorText error={{ code: "unreachable", message: ws.status.coordinator_error }} />
      )}
      <div className="row gap">
        {!running && (
          <Button
            kind="primary"
            icon="play"
            disabled={start.busy}
            onClick={() =>
              void start.run(async () => {
                await host.startService();
                await ws.reloadStatus();
              })
            }
          >
            {start.busy ? t("conn.starting") : t("settings.startService")}
          </Button>
        )}
        <Button icon="refresh" onClick={() => void ws.reloadStatus()}>
          {t("common.refresh")}
        </Button>
      </div>
      <ErrorText error={start.error} />
    </Card>
  );
}

function WorkerPolicyCard() {
  const { t } = useI18n();
  const ws = useWorkspace();
  const save = useAction();
  const policy = ws.status.worker;
  const [slots, setSlots] = useState(String(policy.slots));
  const hasCompute = ws.identity.roles.includes("compute");
  const slotsNum = Number(slots);
  const slotsValid = Number.isInteger(slotsNum) && slotsNum >= 1 && slotsNum <= 256;

  const apply = (enabled: boolean | null, newSlots: number | null) =>
    void save.run(async () => {
      await host.setWorkerPolicy(enabled, newSlots);
      await ws.reloadStatus();
    });

  return (
    <Card>
      <div className="row between">
        <h2>{t("settings.worker")}</h2>
        {hasCompute && (
          <StatusBadge
            tone={policy.enabled ? "ok" : "warn"}
            text={policy.enabled ? t("settings.workerEnabled") : t("settings.workerPaused")}
          />
        )}
      </div>
      {!hasCompute ? (
        <p className="muted small">{t("settings.workerNoCompute")}</p>
      ) : (
        <>
          <p className="muted small">{t("settings.workerLocalOnly")}</p>
          <p className="small">{t("settings.workerImpactPause")}</p>
          <div className="row gap wrap">
            <Button disabled={save.busy} onClick={() => apply(!policy.enabled, null)}>
              {policy.enabled ? t("settings.pause") : t("settings.resume")}
            </Button>
            <label className="inline-field">
              <span>{t("settings.workerSlots")}</span>
              <input
                type="number"
                min={1}
                max={256}
                value={slots}
                onChange={(e) => setSlots(e.target.value)}
                aria-invalid={!slotsValid}
              />
            </label>
            <Button
              disabled={save.busy || !slotsValid || slotsNum === policy.slots}
              onClick={() => apply(null, slotsNum)}
            >
              {save.busy ? t("common.saving") : t("common.save")}
            </Button>
          </div>
        </>
      )}
      <ErrorText error={save.error} />
    </Card>
  );
}

function Devices() {
  const { t, lang } = useI18n();
  const ws = useWorkspace();
  const devices = useRemote(host.listDevices, [ws.tick]);
  const [target, setTarget] = useState<PrincipalView>();
  const revoke = useAction();

  return (
    <Card>
      <h2>{t("settings.devices")}</h2>
      {!ws.isOwner && <p className="muted small">{t("settings.ownerOnly")}</p>}
      <StaleBanner error={devices.error} updatedAt={devices.updatedAt} onRetry={() => void devices.reload()} />
      {devices.data && devices.data.principals.length === 0 && (
        <p className="muted small">{t("settings.devicesEmpty")}</p>
      )}
      <ul className="plain-list">
        {(devices.data?.principals ?? []).map((p) => {
          const self = p.id === ws.identity.device_id;
          return (
            <li key={p.id} className="device-row">
              <div className="grow">
                <strong className="selectable">{p.name}</strong>{" "}
                {self && <span className="muted small">{t("settings.thisDevice")}</span>}
                <div className="muted small">
                  <span className="mono">{p.id}</span> · {roleText(p.roles, t)}
                  {p.cert_not_after && !p.revoked_at && (
                    <> · {t("settings.certExpiry")} {formatTime(p.cert_not_after, lang, t)}</>
                  )}
                </div>
              </div>
              {p.revoked_at ? (
                <StatusBadge tone="bad" text={t("settings.revoked", { time: formatTime(p.revoked_at, lang, t) })} />
              ) : (
                ws.isOwner &&
                !self && (
                  <Button kind="danger" onClick={() => setTarget(p)}>
                    {t("settings.revoke")}
                  </Button>
                )
              )}
            </li>
          );
        })}
      </ul>
      <ConfirmDialog
        open={target !== undefined}
        title={t("settings.revokeTitle", { name: target?.name ?? "" })}
        body={t("settings.revokeBody")}
        confirmText={t("settings.revokeConfirm")}
        danger
        busy={revoke.busy}
        error={revoke.error}
        onClose={() => {
          setTarget(undefined);
          revoke.setError(undefined);
        }}
        onConfirm={() =>
          void revoke.run(async () => {
            if (!target) return;
            await host.revokeDevice(target.id);
            setTarget(undefined);
            await devices.reload();
            await ws.nodes.reload();
          })
        }
      />
    </Card>
  );
}

function General() {
  const { t, lang, setLang } = useI18n();
  const ws = useWorkspace();
  return (
    <Card>
      <h2>{t("settings.about")}</h2>
      <dl className="kv-list">
        <div className="kv">
          <dt>
            <label htmlFor="lang-select">{t("settings.language")}</label>
          </dt>
          <dd>
            <select id="lang-select" value={lang} onChange={(e) => setLang(e.target.value as Lang)}>
              {LANGS.map((l) => (
                <option key={l} value={l}>
                  {t(`lang.${l}`)}
                </option>
              ))}
            </select>
          </dd>
        </div>
        <KV k={t("settings.acheD")} v={ws.host?.ache_d ?? t("settings.acheDMissing")} mono />
        <KV k={t("settings.version", { v: ws.host?.app_version ?? "" })} v={ws.host?.os ?? ""} />
      </dl>
    </Card>
  );
}
