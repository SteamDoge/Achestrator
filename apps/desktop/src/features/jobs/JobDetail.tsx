import { useState } from "react";
import { useI18n } from "../../i18n";
import { host, type JobDetail } from "../../ipc";
import { useAction, useRemote } from "../../hooks";
import { useWorkspace } from "../../workspace";
import {
  formatBytes,
  formatTime,
  jobTone,
  placementText,
  totalShards,
  waitingReasonText,
} from "../../format";
import {
  Button,
  Card,
  ConfirmDialog,
  ErrorText,
  PageHeader,
  StaleBanner,
  StatusBadge,
  UpdatedAt,
} from "../../ui/controls";

export function JobDetailView({ jobId, onBack }: { jobId: string; onBack: () => void }) {
  const { t, lang } = useI18n();
  const ws = useWorkspace();
  const job = useRemote(() => host.getJob(jobId), [jobId, ws.tick], 10_000);
  const [confirmCancel, setConfirmCancel] = useState(false);
  const cancel = useAction();
  const download = useAction();
  const [downloaded, setDownloaded] = useState<string>();
  const d = job.data;

  return (
    <div className="page">
      <PageHeader
        title={t("detail.title", { id: jobId })}
        action={
          <div className="row gap">
            <Button icon="refresh" onClick={() => void job.reload()} disabled={job.loading}>
              {t("common.refresh")}
            </Button>
            <Button onClick={onBack}>{t("common.back")}</Button>
          </div>
        }
      >
        <div className="toolbar">
          {d ? <StatusBadge tone={jobTone(d.state)} text={t(`jobs.state.${d.state}`)} /> : <span />}
          <UpdatedAt at={job.updatedAt} />
        </div>
      </PageHeader>
      <StaleBanner error={job.error} updatedAt={job.updatedAt} onRetry={() => void job.reload()} />
      {d && (
        <>
          <Card>
            <div className="summary-grid">
              <div>
                <div className="big num">{t("jobs.progress", { done: d.counts.succeeded, total: totalShards(d) })}</div>
                {d.counts.failed > 0 && (
                  <div className="bad-text small">{t("jobs.failedCount", { n: d.counts.failed })}</div>
                )}
              </div>
              <ul className="detail-list small">
                <li>{placementText(d.placement, ws.nodeName, t)}</li>
                <li>
                  {t("detail.template", {
                    v: d.template === "file.sha256.v1" ? t("jobs.template.file.sha256.v1") : d.template,
                  })}
                </li>
                <li>{t("detail.created", { time: formatTime(d.created_at, lang, t) })}</li>
                {d.finished_at && <li>{t("detail.finished", { time: formatTime(d.finished_at, lang, t) })}</li>}
                {!d.finished_at && (
                  <li>{t("detail.queueDeadline", { time: formatTime(d.queue_deadline, lang, t) })}</li>
                )}
                <li>{t("detail.runTimeout", { s: d.run_timeout_s })}</li>
              </ul>
            </div>
            {d.state === "cancelling" && <p className="small warn-text">{t("detail.cancelling")}</p>}
            {d.counts.failed > 0 && d.counts.succeeded > 0 && (
              <p className="small">{t("detail.partial")}</p>
            )}
            <div className="row gap wrap">
              {!isTerminal(d) && !d.cancel_requested && (
                <Button kind="danger" onClick={() => setConfirmCancel(true)}>
                  {t("detail.cancel")}
                </Button>
              )}
              <Button
                icon="download"
                disabled={download.busy || !d.shards.some((s) => s.result_digest)}
                onClick={() =>
                  void download.run(async () => {
                    const dir = await host.pickOutputDir();
                    if (!dir) return;
                    const m = await host.downloadResults(jobId, dir);
                    setDownloaded(
                      t("detail.downloaded", {
                        n: m.entries.filter((e) => e.result_file).length,
                        dir,
                      }),
                    );
                  })
                }
              >
                {download.busy ? t("detail.downloading") : t("detail.download")}
              </Button>
            </div>
            {downloaded && (
              <p className="small ok-text selectable" role="status">
                {downloaded}
              </p>
            )}
            <ErrorText error={download.error} />
          </Card>

          {d.waiting_reasons.length > 0 && (
            <Card>
              <h2>{t("detail.waiting")}</h2>
              <ul className="detail-list">
                {d.waiting_reasons.map((r) => (
                  <li key={r}>{waitingReasonText(r, ws.nodeName, t)}</li>
                ))}
              </ul>
            </Card>
          )}

          <Card>
            <h2>{t("detail.shards")}</h2>
            <div className="table-wrap">
              <table className="table">
                <thead>
                  <tr>
                    <th scope="col">#</th>
                    <th scope="col">{t("detail.col.input")}</th>
                    <th scope="col">{t("detail.col.state")}</th>
                    <th scope="col">{t("detail.col.attempt")}</th>
                    <th scope="col">{t("detail.col.node")}</th>
                    <th scope="col">{t("detail.col.result")}</th>
                  </tr>
                </thead>
                <tbody>
                  {d.shards.map((s) => (
                    <tr key={s.ordinal}>
                      <td className="num">{s.ordinal}</td>
                      <td className="ellipsis" title={s.input_digest}>
                        <span className="selectable">{s.input_name ?? s.input_digest.slice(0, 12)}</span>
                        <div className="muted small num">{formatBytes(s.input_bytes, t)}</div>
                      </td>
                      <td>
                        <StatusBadge tone={jobTone(s.state)} text={t(`shard.state.${s.state}`)} />
                      </td>
                      <td className="num">
                        {s.attempts > 0 ? t("detail.attempt", { n: s.attempts }) : t("detail.noAttempt")}
                      </td>
                      <td>{s.node ? (ws.nodeName(s.node) ?? s.node) : "—"}</td>
                      <td className="small">
                        {s.error ? (
                          <span className="bad-text selectable">
                            {s.error.code}: {s.error.message}
                          </span>
                        ) : s.result_digest ? (
                          <span className="mono muted selectable" title={s.result_digest}>
                            {s.result_digest.slice(0, 16)}…
                          </span>
                        ) : (
                          "—"
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </Card>
        </>
      )}
      <ConfirmDialog
        open={confirmCancel}
        title={t("detail.cancel")}
        body={t("detail.cancelConfirm")}
        confirmText={t("detail.cancel")}
        danger
        busy={cancel.busy}
        error={cancel.error}
        onClose={() => setConfirmCancel(false)}
        onConfirm={() =>
          void cancel.run(async () => {
            await host.cancelJob(jobId);
            setConfirmCancel(false);
            await job.reload();
          })
        }
      />
    </div>
  );
}

function isTerminal(d: JobDetail): boolean {
  return d.state === "succeeded" || d.state === "failed" || d.state === "cancelled";
}
