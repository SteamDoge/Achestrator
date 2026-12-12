import { useEffect, useState, type FormEvent } from "react";
import { useI18n, LANGS } from "../../i18n";
import { host, type JoinResult, type LocalStatus } from "../../ipc";
import { useAction } from "../../hooks";
import { Button, Card, ConfirmDialog, ErrorText, Field } from "../../ui/controls";

type Mode = "choose" | "create" | "join";

/** First run: create a workspace on this device or join one with an invite code. */
export function Onboarding({
  status,
  onChanged,
}: {
  status: LocalStatus;
  onChanged: () => Promise<void>;
}) {
  const { t, lang, setLang } = useI18n();
  const [mode, setMode] = useState<Mode>("choose");

  return (
    <div className="onboard">
      <div className="onboard-inner">
        <div className="onboard-top">
          <h1>{t("onboard.title")}</h1>
          <select
            aria-label={t("settings.language")}
            value={lang}
            onChange={(e) => setLang(e.target.value as typeof lang)}
          >
            {LANGS.map((l) => (
              <option key={l} value={l}>
                {t(`lang.${l}`)}
              </option>
            ))}
          </select>
        </div>
        <p className="muted">{t("onboard.subtitle")}</p>

        {status.pending_join ? (
          <PendingJoin initial={undefined} onChanged={onChanged} />
        ) : mode === "choose" ? (
          <div className="choice-grid">
            <Card>
              <h2>{t("onboard.create")}</h2>
              <p className="muted small">{t("onboard.createHint")}</p>
              <Button kind="primary" onClick={() => setMode("create")}>
                {t("onboard.create")}
              </Button>
            </Card>
            <Card>
              <h2>{t("onboard.join")}</h2>
              <p className="muted small">{t("onboard.joinHint")}</p>
              <Button kind="primary" onClick={() => setMode("join")}>
                {t("onboard.join")}
              </Button>
            </Card>
          </div>
        ) : mode === "create" ? (
          <CreateForm onBack={() => setMode("choose")} onDone={onChanged} />
        ) : (
          <JoinForm onBack={() => setMode("choose")} onChanged={onChanged} />
        )}
        <p className="muted small">{t("onboard.headless")}</p>
      </div>
    </div>
  );
}

function CreateForm({ onBack, onDone }: { onBack: () => void; onDone: () => Promise<void> }) {
  const { t } = useI18n();
  const [workspaceName, setWorkspaceName] = useState("");
  const [deviceName, setDeviceName] = useState("");
  const [lan, setLan] = useState(false);
  const [advertise, setAdvertise] = useState("");
  const [compute, setCompute] = useState(true);
  const action = useAction();

  const submit = (e: FormEvent) => {
    e.preventDefault();
    void action.run(async () => {
      await host.initWorkspace({
        workspace_name: workspaceName.trim(),
        device_name: deviceName.trim(),
        listen_lan: lan,
        compute,
        advertise: lan && advertise.trim() ? advertise.trim() : null,
      });
      await onDone();
    });
  };

  return (
    <Card>
      <form className="form" onSubmit={submit}>
        <h2>{t("onboard.create")}</h2>
        <p className="muted small">{t("onboard.createHint")}</p>
        <Field label={t("onboard.workspaceName")}>
          <input
            required
            maxLength={64}
            value={workspaceName}
            onChange={(e) => setWorkspaceName(e.target.value)}
            autoFocus
          />
        </Field>
        <Field label={t("onboard.deviceName")}>
          <input
            required
            maxLength={64}
            value={deviceName}
            onChange={(e) => setDeviceName(e.target.value)}
          />
        </Field>
        <fieldset>
          <legend>{t("onboard.listen")}</legend>
          <label className="radio">
            <input type="radio" name="listen" checked={!lan} onChange={() => setLan(false)} />
            {t("onboard.listenLocal")}
          </label>
          <label className="radio">
            <input type="radio" name="listen" checked={lan} onChange={() => setLan(true)} />
            {t("onboard.listenLan")}
          </label>
          {lan && (
            <Field label={t("onboard.advertise")} hint={t("onboard.listenLanHint")}>
              <input value={advertise} onChange={(e) => setAdvertise(e.target.value)} />
            </Field>
          )}
        </fieldset>
        <fieldset>
          <legend>{t("onboard.compute")}</legend>
          <label className="radio">
            <input type="radio" name="compute" checked={compute} onChange={() => setCompute(true)} />
            {t("onboard.computeYes")}
          </label>
          <label className="radio">
            <input
              type="radio"
              name="compute"
              checked={!compute}
              onChange={() => setCompute(false)}
            />
            {t("onboard.computeNo")}
          </label>
        </fieldset>
        <ErrorText error={action.error} />
        <div className="row gap">
          <Button onClick={onBack}>{t("common.back")}</Button>
          <Button
            kind="primary"
            type="submit"
            disabled={action.busy || !workspaceName.trim() || !deviceName.trim()}
          >
            {action.busy ? t("onboard.creating") : t("onboard.submitCreate")}
          </Button>
        </div>
      </form>
    </Card>
  );
}

function JoinForm({ onBack, onChanged }: { onBack: () => void; onChanged: () => Promise<void> }) {
  const { t } = useI18n();
  const [invite, setInvite] = useState("");
  const [deviceName, setDeviceName] = useState("");
  const [result, setResult] = useState<JoinResult>();
  const action = useAction();

  if (result) return <PendingJoin initial={result} onChanged={onChanged} />;

  const submit = (e: FormEvent) => {
    e.preventDefault();
    void action.run(async () => {
      const r = await host.joinWorkspace(invite.trim(), deviceName.trim());
      if (r.state === "approved") {
        await onChanged();
      } else {
        setResult(r);
      }
    });
  };

  return (
    <Card>
      <form className="form" onSubmit={submit}>
        <h2>{t("onboard.join")}</h2>
        <p className="muted small">{t("onboard.joinHint")}</p>
        <Field label={t("onboard.invite")}>
          <textarea
            required
            rows={3}
            className="mono"
            placeholder={t("onboard.invitePlaceholder")}
            value={invite}
            onChange={(e) => setInvite(e.target.value)}
            autoFocus
          />
        </Field>
        <Field label={t("onboard.deviceName")}>
          <input
            required
            maxLength={64}
            value={deviceName}
            onChange={(e) => setDeviceName(e.target.value)}
          />
        </Field>
        <ErrorText error={action.error} />
        <div className="row gap">
          <Button onClick={onBack}>{t("common.back")}</Button>
          <Button
            kind="primary"
            type="submit"
            disabled={action.busy || !invite.trim() || !deviceName.trim()}
          >
            {action.busy ? t("onboard.joining") : t("onboard.submitJoin")}
          </Button>
        </div>
      </form>
    </Card>
  );
}

/** Shows the verification code and polls `join --resume --no-wait` until decided. */
function PendingJoin({
  initial,
  onChanged,
}: {
  initial: JoinResult | undefined;
  onChanged: () => Promise<void>;
}) {
  const { t } = useI18n();
  const [result, setResult] = useState<JoinResult | undefined>(initial);
  const [confirmAbandon, setConfirmAbandon] = useState(false);
  const check = useAction();
  const abandon = useAction();

  const runCheck = () =>
    check.run(async () => {
      const r = await host.joinResume();
      setResult(r);
      if (r.state === "approved") await onChanged();
    });

  useEffect(() => {
    if (!initial) void runCheck();
    const id = window.setInterval(() => void runCheck(), 5_000);
    return () => window.clearInterval(id);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  // A rejected or expired request is removed by ache-d and surfaces as a stable error code;
  // refresh the local status so the first-run choice shows again.
  const decided =
    check.error &&
    (check.error.code === "enrollment_rejected" || check.error.code === "enrollment_expired");

  return (
    <Card>
      <h2>{t("onboard.pendingTitle")}</h2>
      <p className="muted">{t("onboard.pendingBody")}</p>
      <div className="code-box" aria-live="polite">
        <span className="muted small">{t("onboard.verificationCode")}</span>
        <span className="code mono selectable">
          {result ? result.verification_code : "—"}
        </span>
      </div>
      {!result && <p className="muted small">{t("onboard.pendingUnknownCode")}</p>}
      <p className="muted small">{t("onboard.autoCheck")}</p>
      <ErrorText error={check.error} />
      <div className="row gap">
        {decided ? (
          <Button kind="primary" onClick={() => void onChanged()}>
            {t("common.back")}
          </Button>
        ) : (
          <Button icon="refresh" disabled={check.busy} onClick={() => void runCheck()}>
            {check.busy ? t("onboard.checking") : t("onboard.checkNow")}
          </Button>
        )}
        <Button kind="danger" onClick={() => setConfirmAbandon(true)}>
          {t("onboard.abandon")}
        </Button>
      </div>
      <ConfirmDialog
        open={confirmAbandon}
        title={t("onboard.abandon")}
        body={t("onboard.abandonConfirm")}
        confirmText={t("onboard.abandon")}
        danger
        busy={abandon.busy}
        error={abandon.error}
        onClose={() => setConfirmAbandon(false)}
        onConfirm={() =>
          void abandon.run(async () => {
            await host.joinAbandon();
            setConfirmAbandon(false);
            await onChanged();
          })
        }
      />
    </Card>
  );
}
