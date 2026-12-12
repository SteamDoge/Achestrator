import { useState } from "react";
import { useI18n } from "../../i18n";
import {
  host,
  newIdempotencyKey,
  type PickedFile,
  type Placement,
  type UploadProgress,
} from "../../ipc";
import { useAction } from "../../hooks";
import { useWorkspace } from "../../workspace";
import { buildPlacement, formatBytes, nodeStatus, nodeTone } from "../../format";
import { Button, Dialog, ErrorText, StatusBadge } from "../../ui/controls";
import { Icon } from "../../ui/Icon";

type Mode = Placement["mode"];
const MAX_INPUTS = 256;

/**
 * Pick files → choose target → review → submit. One draft has one idempotency key: retrying an
 * unchanged draft reuses it, editing the draft creates a new one.
 */
export function NewJobDialog({
  open,
  onClose,
  onSubmitted,
}: {
  open: boolean;
  onClose: () => void;
  onSubmitted: (jobId: string) => void;
}) {
  const { t } = useI18n();
  const ws = useWorkspace();
  const [files, setFiles] = useState<PickedFile[]>([]);
  const [mode, setMode] = useState<Mode>("auto");
  const [pinned, setPinned] = useState("");
  const [pool, setPool] = useState<string[]>([]);
  const [key, setKey] = useState(newIdempotencyKey);
  const [progress, setProgress] = useState<UploadProgress>();
  const picking = useAction();
  const submit = useAction();
  const nodes = ws.nodes.data?.nodes ?? [];

  const edit = () => {
    setKey(newIdempotencyKey());
    submit.setError(undefined);
  };
  const reset = () => {
    setFiles([]);
    setMode("auto");
    setPinned("");
    setPool([]);
    setProgress(undefined);
    setKey(newIdempotencyKey());
    submit.setError(undefined);
  };
  const close = () => {
    if (submit.busy) return;
    reset();
    onClose();
  };

  const addFiles = () =>
    void picking.run(async () => {
      const picked = await host.pickInputFiles();
      if (picked.length === 0) return;
      setFiles((cur) => {
        const seen = new Set(cur.map((f) => f.path));
        return [...cur, ...picked.filter((f) => !seen.has(f.path))];
      });
      edit();
    });

  const placement = buildPlacement(mode, pinned, pool);
  const totalBytes = files.reduce((s, f) => s + f.size, 0);
  const targets = placement && placement.mode !== "auto" ? (placement.mode === "pinned" ? [placement.node] : placement.nodes) : [];
  const targetNotReady = targets.some((id) => {
    const n = nodes.find((x) => x.id === id);
    return !n || !["ready", "running", "busy"].includes(nodeStatus(n));
  });
  const tooMany = files.length > MAX_INPUTS;
  const canSubmit = files.length > 0 && placement !== null && !tooMany && !submit.busy;

  const doSubmit = () =>
    void submit.run(async () => {
      if (!placement) return;
      const out = await host.submitJob(
        { files: files.map((f) => f.path), placement, idempotency_key: key },
        setProgress,
      );
      reset();
      onSubmitted(out.job_id);
    });

  return (
    <Dialog
      open={open}
      title={t("newjob.title")}
      onClose={close}
      wide
      footer={
        <>
          <Button onClick={close} disabled={submit.busy}>
            {t("common.cancel")}
          </Button>
          <Button kind="primary" disabled={!canSubmit} onClick={doSubmit}>
            {submit.busy ? t("newjob.submitting") : submit.error ? t("common.retry") : t("newjob.submit")}
          </Button>
        </>
      }
    >
      <p className="muted small">{t("newjob.template")}</p>

      <h3>{t("newjob.step.files")}</h3>
      {files.length === 0 ? (
        <p className="muted small">{t("newjob.noFiles")}</p>
      ) : (
        <ul className="file-list">
          {files.map((f) => (
            <li key={f.path}>
              <Icon name="file" />
              <span className="ellipsis grow selectable" title={f.path}>
                {f.name}
              </span>
              <span className="num small muted">{formatBytes(f.size, t)}</span>
              <button
                type="button"
                className="icon-btn"
                aria-label={t("newjob.remove", { name: f.name })}
                disabled={submit.busy}
                onClick={() => {
                  setFiles((cur) => cur.filter((x) => x.path !== f.path));
                  edit();
                }}
              >
                <Icon name="x" />
              </button>
            </li>
          ))}
        </ul>
      )}
      <Button icon="plus" onClick={addFiles} disabled={picking.busy || submit.busy}>
        {files.length === 0 ? t("newjob.pickFiles") : t("newjob.addMore")}
      </Button>
      <ErrorText error={picking.error} />

      <h3>{t("newjob.step.target")}</h3>
      <fieldset disabled={submit.busy}>
        <label className="radio">
          <input
            type="radio"
            name="mode"
            checked={mode === "auto"}
            onChange={() => {
              setMode("auto");
              edit();
            }}
          />
          {t("newjob.target.auto")}
        </label>
        <label className="radio">
          <input
            type="radio"
            name="mode"
            checked={mode === "pinned"}
            onChange={() => {
              setMode("pinned");
              edit();
            }}
          />
          {t("newjob.target.pinned")}
        </label>
        {mode === "pinned" && (
          <select
            aria-label={t("newjob.chooseNode")}
            value={pinned}
            onChange={(e) => {
              setPinned(e.target.value);
              edit();
            }}
          >
            <option value="">{t("newjob.chooseNode")}</option>
            {nodes.map((n) => (
              <option key={n.id} value={n.id}>
                {n.name} · {t(`nodes.status.${nodeStatus(n)}`)}
              </option>
            ))}
          </select>
        )}
        <label className="radio">
          <input
            type="radio"
            name="mode"
            checked={mode === "pool"}
            onChange={() => {
              setMode("pool");
              edit();
            }}
          />
          {t("newjob.target.pool")}
        </label>
        {mode === "pool" && (
          <ul className="plain-list pool-list">
            {nodes.map((n) => {
              const s = nodeStatus(n);
              return (
                <li key={n.id}>
                  <label className="radio">
                    <input
                      type="checkbox"
                      checked={pool.includes(n.id)}
                      onChange={(e) => {
                        setPool((cur) =>
                          e.target.checked ? [...cur, n.id] : cur.filter((x) => x !== n.id),
                        );
                        edit();
                      }}
                    />
                    <span className="grow">{n.name}</span>
                    <StatusBadge tone={nodeTone(s)} text={t(`nodes.status.${s}`)} />
                  </label>
                </li>
              );
            })}
          </ul>
        )}
      </fieldset>
      {nodes.length === 0 && <p className="small warn-text">{t("newjob.noNodes")}</p>}
      {mode === "pool" && pool.length === 0 && <p className="small warn-text">{t("newjob.poolEmpty")}</p>}
      {targetNotReady && <p className="small warn-text">{t("newjob.targetOffline")}</p>}

      <h3>{t("newjob.step.review")}</h3>
      <p className="num">{t("newjob.summary", { n: files.length, size: formatBytes(totalBytes, t) })}</p>
      <p className="muted small">{t("newjob.duplicates")}</p>
      {tooMany && <p className="small bad-text">{t("newjob.tooMany", { n: MAX_INPUTS })}</p>}
      {progress && (
        <p className="small" role="status" aria-live="polite">
          {t(`newjob.progress.${progress.phase}`, {
            name: progress.name,
            i: progress.file_index + 1,
            n: progress.file_count,
          })}
        </p>
      )}
      <ErrorText error={submit.error} />
      {submit.error && <p className="muted small">{t("newjob.retryHint")}</p>}
    </Dialog>
  );
}
