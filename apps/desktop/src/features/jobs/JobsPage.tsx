import { useState } from "react";
import { useI18n } from "../../i18n";
import { host } from "../../ipc";
import { useRemote } from "../../hooks";
import { useWorkspace } from "../../workspace";
import { formatTime, jobTone, placementText, progressText, shortId } from "../../format";
import { Button, PageHeader, StaleBanner, StatusBadge, UpdatedAt } from "../../ui/controls";
import { NewJobDialog } from "./NewJobDialog";
import { JobDetailView } from "./JobDetail";

export function JobsPage() {
  const { t, lang } = useI18n();
  const ws = useWorkspace();
  const [creating, setCreating] = useState(false);
  const [selected, setSelected] = useState<string>();
  // Events trigger refetches; the 15 s interval covers a lost long-poll.
  const jobs = useRemote(() => host.listJobs(100), [ws.tick], 15_000);

  if (selected) {
    return <JobDetailView jobId={selected} onBack={() => setSelected(undefined)} />;
  }

  const list = jobs.data?.jobs ?? [];
  return (
    <div className="page">
      <PageHeader
        title={t("jobs.title")}
        action={
          <Button kind="primary" icon="plus" onClick={() => setCreating(true)}>
            {t("jobs.new")}
          </Button>
        }
      >
        <div className="toolbar">
          <span />
          <div className="row gap">
            <UpdatedAt at={jobs.updatedAt} />
            <Button icon="refresh" disabled={jobs.loading} onClick={() => void jobs.reload()}>
              {t("common.refresh")}
            </Button>
          </div>
        </div>
      </PageHeader>
      <StaleBanner error={jobs.error} updatedAt={jobs.updatedAt} onRetry={() => void jobs.reload()} />
      {jobs.data && list.length === 0 && <p className="empty">{t("jobs.empty")}</p>}
      {list.length > 0 && (
        <div className="table-wrap">
          <table className="table">
            <thead>
              <tr>
                <th scope="col">{t("jobs.col.job")}</th>
                <th scope="col">{t("jobs.col.state")}</th>
                <th scope="col">{t("jobs.col.progress")}</th>
                <th scope="col">{t("jobs.col.placement")}</th>
                <th scope="col">{t("jobs.col.created")}</th>
              </tr>
            </thead>
            <tbody>
              {list.map((j) => (
                <tr key={j.job_id}>
                  <td>
                    <button
                      type="button"
                      className="link-btn mono"
                      onClick={() => setSelected(j.job_id)}
                      title={j.job_id}
                    >
                      {shortId(j.job_id)}
                    </button>
                  </td>
                  <td>
                    <StatusBadge tone={jobTone(j.state)} text={t(`jobs.state.${j.state}`)} />
                  </td>
                  <td className="num">
                    {progressText(j)}
                    {j.counts.failed > 0 && (
                      <span className="bad-text small"> · {t("jobs.failedCount", { n: j.counts.failed })}</span>
                    )}
                  </td>
                  <td className="ellipsis">{placementText(j.placement, ws.nodeName, t)}</td>
                  <td className="num small">{formatTime(j.created_at, lang, t)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      <NewJobDialog
        open={creating}
        onClose={() => setCreating(false)}
        onSubmitted={(id) => {
          setCreating(false);
          void jobs.reload();
          setSelected(id);
        }}
      />
    </div>
  );
}
