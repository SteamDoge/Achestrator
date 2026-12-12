import { useEffect, useRef, useState, type ReactNode } from "react";
import { useI18n } from "../i18n";
import type { HostError } from "../ipc";
import { errorTitle, formatTime, type Tone } from "../format";
import { Icon, type IconName } from "./Icon";

export function Button({
  children,
  onClick,
  kind = "secondary",
  disabled,
  icon,
  type = "button",
  title,
}: {
  children: ReactNode;
  onClick?: () => void;
  kind?: "primary" | "secondary" | "danger" | "ghost";
  disabled?: boolean;
  icon?: IconName;
  type?: "button" | "submit";
  title?: string;
}) {
  return (
    <button
      type={type}
      className={`btn btn-${kind}`}
      onClick={onClick}
      disabled={disabled}
      title={title}
    >
      {icon && <Icon name={icon} />}
      <span>{children}</span>
    </button>
  );
}

export function PageHeader({
  title,
  action,
  children,
}: {
  title: string;
  action?: ReactNode;
  children?: ReactNode;
}) {
  return (
    <header className="page-header">
      <div className="page-header-row">
        <h1>{title}</h1>
        {action && <div className="page-action">{action}</div>}
      </div>
      {children}
    </header>
  );
}

export function Card({ children, className }: { children: ReactNode; className?: string }) {
  return <section className={`card ${className ?? ""}`}>{children}</section>;
}

const TONE_ICON: Record<Tone, IconName> = {
  ok: "check",
  busy: "play",
  warn: "pause",
  bad: "x",
  muted: "clock",
};

/** Status is always icon + text, never colour alone. */
export function StatusBadge({ tone, text }: { tone: Tone; text: string }) {
  return (
    <span className={`badge tone-${tone}`}>
      <Icon name={TONE_ICON[tone]} size={12} />
      <span>{text}</span>
    </span>
  );
}

export function ErrorText({ error }: { error: HostError | undefined }) {
  const { t } = useI18n();
  if (!error) return null;
  return (
    <div className="error-text" role="alert">
      <Icon name="alert" />
      <div>
        <strong>{errorTitle(error, t)}</strong>
        <div className="muted small selectable">{error.message}</div>
      </div>
    </div>
  );
}

/** Coordinator-unreachable banner with the time of the last confirmed data. */
export function StaleBanner({
  error,
  updatedAt,
  onRetry,
}: {
  error: HostError | undefined;
  updatedAt: Date | undefined;
  onRetry?: () => void;
}) {
  const { t, lang } = useI18n();
  if (!error) return null;
  return (
    <div className="banner banner-warn" role="status">
      <Icon name="alert" />
      <div className="grow">
        <strong>{errorTitle(error, t)}</strong>
        <div className="small">
          {updatedAt
            ? t("conn.showingLast", { time: formatTime(updatedAt.toISOString(), lang, t) })
            : t("conn.noData")}
        </div>
        <div className="small muted selectable">{error.message}</div>
      </div>
      {onRetry && (
        <Button icon="refresh" onClick={onRetry}>
          {t("common.retry")}
        </Button>
      )}
    </div>
  );
}

export function UpdatedAt({ at }: { at: Date | undefined }) {
  const { t, lang } = useI18n();
  return (
    <span className="muted small">
      {at
        ? t("common.lastUpdated", { time: formatTime(at.toISOString(), lang, t) })
        : t("common.notUpdated")}
    </span>
  );
}

export function CopyButton({ text }: { text: string }) {
  const { t } = useI18n();
  const [copied, setCopied] = useState(false);
  return (
    <Button
      icon={copied ? "check" : "copy"}
      onClick={() => {
        void navigator.clipboard.writeText(text).then(() => {
          setCopied(true);
          window.setTimeout(() => setCopied(false), 2000);
        });
      }}
    >
      {copied ? t("common.copied") : t("common.copy")}
    </Button>
  );
}

/**
 * Modal dialog on the native `<dialog>` element: focus is trapped by the browser, Esc closes
 * it, and focus returns to the element that opened it.
 */
export function Dialog({
  title,
  open,
  onClose,
  children,
  footer,
  wide,
}: {
  title: string;
  open: boolean;
  onClose: () => void;
  children: ReactNode;
  footer?: ReactNode;
  wide?: boolean;
}) {
  const { t } = useI18n();
  const ref = useRef<HTMLDialogElement>(null);
  const opener = useRef<Element | null>(null);
  const onCloseRef = useRef(onClose);
  useEffect(() => {
    onCloseRef.current = onClose;
  });

  useEffect(() => {
    const d = ref.current;
    if (!d) return;
    if (open && !d.open) {
      opener.current = document.activeElement;
      d.showModal();
    } else if (!open && d.open) {
      d.close();
    }
  }, [open]);

  useEffect(() => {
    const d = ref.current;
    if (!d) return;
    const onCancel = (e: Event) => {
      e.preventDefault();
      onCloseRef.current();
    };
    const onClosed = () => {
      const el = opener.current;
      if (el instanceof HTMLElement) el.focus();
    };
    d.addEventListener("cancel", onCancel);
    d.addEventListener("close", onClosed);
    return () => {
      d.removeEventListener("cancel", onCancel);
      d.removeEventListener("close", onClosed);
    };
  }, []);

  return (
    <dialog ref={ref} className={`dialog ${wide ? "dialog-wide" : ""}`} aria-label={title}>
      {open && (
        <>
          <div className="dialog-head">
            <h2>{title}</h2>
            <button type="button" className="icon-btn" onClick={onClose} aria-label={t("common.close")}>
              <Icon name="x" />
            </button>
          </div>
          <div className="dialog-body">{children}</div>
          {footer && <div className="dialog-foot">{footer}</div>}
        </>
      )}
    </dialog>
  );
}

export function ConfirmDialog({
  open,
  title,
  body,
  confirmText,
  danger,
  busy,
  error,
  onConfirm,
  onClose,
}: {
  open: boolean;
  title: string;
  body: string;
  confirmText: string;
  danger?: boolean;
  busy?: boolean;
  error?: HostError;
  onConfirm: () => void;
  onClose: () => void;
}) {
  const { t } = useI18n();
  return (
    <Dialog
      open={open}
      title={title}
      onClose={onClose}
      footer={
        <>
          <Button onClick={onClose}>{t("common.cancel")}</Button>
          <Button kind={danger ? "danger" : "primary"} onClick={onConfirm} disabled={busy}>
            {confirmText}
          </Button>
        </>
      }
    >
      <p>{body}</p>
      <ErrorText error={error} />
    </Dialog>
  );
}

export function Field({
  label,
  children,
  hint,
}: {
  label: string;
  children: ReactNode;
  hint?: string;
}) {
  return (
    <label className="field">
      <span className="field-label">{label}</span>
      {children}
      {hint && <span className="field-hint">{hint}</span>}
    </label>
  );
}

export function KV({ k, v, mono }: { k: string; v: ReactNode; mono?: boolean }) {
  return (
    <div className="kv">
      <dt>{k}</dt>
      <dd className={mono ? "mono selectable" : "selectable"}>{v}</dd>
    </div>
  );
}
