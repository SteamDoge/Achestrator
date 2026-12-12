import { useState } from "react";
import { useI18n } from "../../i18n";
import { host, type CreateInviteResponse, type Role } from "../../ipc";
import { useAction } from "../../hooks";
import { formatTime } from "../../format";
import { Button, CopyButton, Dialog, ErrorText } from "../../ui/controls";

const TTLS: { s: number; key: "invite.ttl10m" | "invite.ttl1h" | "invite.ttl24h" }[] = [
  { s: 600, key: "invite.ttl10m" },
  { s: 3600, key: "invite.ttl1h" },
  { s: 86400, key: "invite.ttl24h" },
];

/** Owner: create a one-time invite and show it with a copy button and its expiry. */
export function AddDeviceDialog({
  open,
  onClose,
  localOnly,
}: {
  open: boolean;
  onClose: () => void;
  localOnly: boolean;
}) {
  const { t, lang } = useI18n();
  const [manage, setManage] = useState(true);
  const [compute, setCompute] = useState(true);
  const [ttl, setTtl] = useState(600);
  const [invite, setInvite] = useState<CreateInviteResponse>();
  const action = useAction();

  const close = () => {
    setInvite(undefined);
    action.setError(undefined);
    onClose();
  };

  const roles: Role[] = [...(manage ? (["manage"] as const) : []), ...(compute ? (["compute"] as const) : [])];

  return (
    <Dialog
      open={open}
      title={t("invite.title")}
      onClose={close}
      footer={
        invite ? (
          <Button kind="primary" onClick={close}>
            {t("common.close")}
          </Button>
        ) : (
          <>
            <Button onClick={close}>{t("common.cancel")}</Button>
            <Button
              kind="primary"
              disabled={action.busy || roles.length === 0}
              onClick={() =>
                void action.run(async () => {
                  setInvite(await host.createInvite(roles, ttl));
                })
              }
            >
              {action.busy ? t("invite.creating") : t("invite.create")}
            </Button>
          </>
        )
      }
    >
      <p className="muted small">{t("invite.body")}</p>
      {localOnly && (
        <div className="banner banner-warn small" role="note">
          {t("invite.localOnlyWarning")}
        </div>
      )}
      {!invite ? (
        <div className="form">
          <fieldset>
            <legend>{t("invite.roles")}</legend>
            <label className="radio">
              <input type="checkbox" checked={manage} onChange={(e) => setManage(e.target.checked)} />
              {t("role.manage")}
            </label>
            <label className="radio">
              <input type="checkbox" checked={compute} onChange={(e) => setCompute(e.target.checked)} />
              {t("role.compute")}
            </label>
            {roles.length === 0 && <span className="field-hint">{t("invite.noRoles")}</span>}
          </fieldset>
          <fieldset>
            <legend>{t("invite.ttl")}</legend>
            {TTLS.map((o) => (
              <label key={o.s} className="radio">
                <input type="radio" name="ttl" checked={ttl === o.s} onChange={() => setTtl(o.s)} />
                {t(o.key)}
              </label>
            ))}
          </fieldset>
        </div>
      ) : (
        <div className="form">
          <span className="field-label">{t("invite.code")}</span>
          <textarea className="mono invite-code" readOnly rows={4} value={invite.invite} />
          <div className="row gap">
            <CopyButton text={invite.invite} />
            <span className="small">{t("invite.expires", { time: formatTime(invite.expires_at, lang, t) })}</span>
          </div>
          <span className="muted small">{t("invite.addresses", { v: invite.addresses.join(", ") })}</span>
          <span className="muted small">{t("enroll.checkHint")}</span>
        </div>
      )}
      <ErrorText error={action.error} />
    </Dialog>
  );
}
