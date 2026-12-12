// The only module that talks to the Tauri host. Types mirror the Rust DTOs in
// crates/domain/src/api.rs, crates/client/src/identity.rs and apps/desktop/src-tauri/src.
import { Channel, invoke } from "@tauri-apps/api/core";

// ---- shared ----------------------------------------------------------------------------------

export type Role = "owner" | "manage" | "compute";

/** Error shape of every host command (`HostError`). */
export interface HostError {
  code: string;
  message: string;
}

export function isHostError(e: unknown): e is HostError {
  return (
    typeof e === "object" &&
    e !== null &&
    typeof (e as HostError).code === "string" &&
    typeof (e as HostError).message === "string"
  );
}

/** Normalises anything thrown by `invoke` into a `HostError`. */
export function toHostError(e: unknown): HostError {
  if (isHostError(e)) return e;
  if (e instanceof Error) return { code: "local", message: e.message };
  return { code: "local", message: String(e) };
}

// ---- identity / local ------------------------------------------------------------------------

export interface IdentityMeta {
  workspace_id: string;
  workspace_name: string;
  device_id: string;
  device_name: string;
  addresses: string[];
  ca_fingerprint: string;
  roles: Role[];
  /** Unix seconds. */
  cert_not_after: number;
}

export interface WorkerPolicy {
  enabled: boolean;
  slots: number;
}

export interface LimitsView {
  max_inputs_per_job: number;
  max_artifact_bytes: number;
  max_job_input_bytes: number;
  workspace_quota_bytes: number;
  workspace_used_bytes: number;
}

export interface PrincipalView {
  id: string;
  kind: "device" | "app";
  name: string;
  roles: Role[];
  created_at: string;
  revoked_at?: string;
  cert_not_after?: string;
}

export interface InfoResponse {
  workspace_id: string;
  workspace_name: string;
  workspace_epoch: string;
  api_major: number;
  api_minor: number;
  features: string[];
  server_time: string;
  server_version: string;
  principal: PrincipalView;
  limits: LimitsView;
}

export interface LocalStatus {
  home: string;
  identity: IdentityMeta | null;
  hosts_coordinator: boolean;
  service_running: boolean;
  coordinator_reachable: boolean;
  coordinator_error: string | null;
  info: InfoResponse | null;
  worker: WorkerPolicy;
  pending_join: boolean;
}

export interface HostInfo {
  home: string;
  ache_d: string | null;
  enrolled: boolean;
  app_version: string;
  os: string;
}

export type EnrollmentState = "pending" | "approved" | "rejected" | "expired";

export interface JoinResult {
  state: EnrollmentState;
  enrollment_id: string;
  verification_code: string;
  key_fingerprint: string;
  identity: IdentityMeta | null;
}

export interface InitRequest {
  workspace_name: string;
  device_name: string;
  listen_lan: boolean;
  compute: boolean;
  advertise?: string | null;
}

// ---- coordinator -----------------------------------------------------------------------------

export interface Capabilities {
  os: string;
  arch: string;
  agent_version: string;
  cpu_logical: number | null;
  memory_total_bytes: number | null;
  memory_available_bytes: number | null;
  scratch_available_bytes: number | null;
  templates: string[];
  isolation: string;
  hard_memory_limit: boolean;
  sampled_at: string;
}

export interface NodeView {
  id: string;
  name: string;
  roles: Role[];
  online: boolean;
  accepting: boolean;
  slots: number;
  active_leases: number;
  last_seen: string | null;
  capabilities: Capabilities | null;
  not_ready: string[];
}

export interface NodeList {
  nodes: NodeView[];
  server_time: string;
}

export interface CreateInviteResponse {
  invite: string;
  expires_at: string;
  roles: Role[];
  addresses: string[];
  ca_fingerprint: string;
}

export interface EnrollmentItem {
  enrollment_id: string;
  state: EnrollmentState;
  device_name: string;
  key_fingerprint: string;
  max_roles: Role[];
  created_at: string;
  principal_id?: string;
  roles?: Role[];
  workspace_name?: string;
  verification_code: string;
}

export interface PrincipalList {
  principals: PrincipalView[];
}

export type JobState = "queued" | "running" | "cancelling" | "succeeded" | "failed" | "cancelled";
export type ShardState = "queued" | "leased" | "running" | "succeeded" | "failed" | "cancelled";

export type Placement =
  | { mode: "auto" }
  | { mode: "pinned"; node: string }
  | { mode: "pool"; nodes: string[] };

export interface ShardCounts {
  queued: number;
  active: number;
  succeeded: number;
  failed: number;
  cancelled: number;
}

export interface JobSummary {
  job_id: string;
  owner: string;
  template: string;
  placement: Placement;
  state: JobState;
  revision: number;
  created_at: string;
  finished_at: string | null;
  counts: ShardCounts;
}

export interface ShardView {
  ordinal: number;
  input_digest: string;
  input_name: string | null;
  input_bytes: number;
  state: ShardState;
  attempts: number;
  generation: number;
  node: string | null;
  result_digest: string | null;
  result_bytes: number | null;
  error: { code: string; message: string } | null;
}

export interface JobDetail extends JobSummary {
  queue_deadline: string;
  run_timeout_s: number;
  cancel_requested: boolean;
  shards: ShardView[];
  waiting_reasons: string[];
  event_cursor: number;
}

export interface JobList {
  jobs: JobSummary[];
  next_cursor: string | null;
  event_cursor: number;
  workspace_epoch: string;
}

export interface CancelResponse {
  job_id: string;
  state: JobState;
}

export interface EventView {
  id: number;
  kind: string;
  job_id: string | null;
  revision: number | null;
  state: string | null;
  at: string;
}

export interface EventPage {
  events: EventView[];
  next_cursor: number;
  workspace_epoch: string;
}

export interface PickedFile {
  path: string;
  name: string;
  size: number;
}

export interface NewJobRequest {
  files: string[];
  placement: Placement;
  idempotency_key: string;
  queue_ttl_s?: number;
  run_timeout_s?: number;
}

export type UploadPhase = "hashing" | "uploading" | "done" | "skipped";

export interface UploadProgress {
  file_index: number;
  file_count: number;
  name: string;
  phase: UploadPhase;
  size: number;
}

export interface SubmitOutcome {
  job_id: string;
  state: JobState;
  input_count: number;
  skipped_duplicates: number;
  uploaded_bytes: number;
}

export interface ManifestEntry {
  ordinal: number;
  input_name: string | null;
  input_digest: string;
  state: string;
  result_digest: string | null;
  result_file: string | null;
  value: string | null;
  error: string | null;
}

export interface Manifest {
  job_id: string;
  state: string;
  template: string;
  entries: ManifestEntry[];
}

// ---- commands --------------------------------------------------------------------------------

async function call<T>(cmd: string, args?: Record<string, unknown>): Promise<T> {
  try {
    return await invoke<T>(cmd, args);
  } catch (e) {
    throw toHostError(e);
  }
}

export const host = {
  hostInfo: () => call<HostInfo>("host_info"),
  localStatus: () => call<LocalStatus>("local_status"),
  initWorkspace: (req: InitRequest) => call<IdentityMeta>("init_workspace", { req }),
  joinWorkspace: (invite: string, deviceName: string) =>
    call<JoinResult>("join_workspace", { invite, deviceName }),
  joinResume: () => call<JoinResult>("join_resume"),
  joinAbandon: () => call<void>("join_abandon"),
  setWorkerPolicy: (enabled: boolean | null, slots: number | null) =>
    call<WorkerPolicy>("set_worker_policy", { enabled, slots }),
  startService: () => call<LocalStatus>("start_service"),

  workspaceInfo: () => call<InfoResponse>("workspace_info"),
  listNodes: () => call<NodeList>("list_nodes"),
  createInvite: (roles: Role[], ttlS: number | null) =>
    call<CreateInviteResponse>("create_invite", { roles, ttlS }),
  listEnrollments: () => call<EnrollmentItem[]>("list_enrollments"),
  approveEnrollment: (enrollmentId: string) =>
    call<EnrollmentItem>("approve_enrollment", { enrollmentId }),
  rejectEnrollment: (enrollmentId: string) =>
    call<EnrollmentItem>("reject_enrollment", { enrollmentId }),
  listDevices: () => call<PrincipalList>("list_devices"),
  revokeDevice: (principalId: string) => call<PrincipalView>("revoke_device", { principalId }),
  listJobs: (limit = 50) => call<JobList>("list_jobs", { limit }),
  getJob: (jobId: string) => call<JobDetail>("get_job", { jobId }),
  cancelJob: (jobId: string) => call<CancelResponse>("cancel_job", { jobId }),
  waitEvents: (after: number, waitMs: number) => call<EventPage>("wait_events", { after, waitMs }),
  pickInputFiles: () => call<PickedFile[]>("pick_input_files"),
  pickOutputDir: () => call<string | null>("pick_output_dir"),
  submitJob: (req: NewJobRequest, onProgress: (p: UploadProgress) => void) => {
    const channel = new Channel<UploadProgress>();
    channel.onmessage = onProgress;
    return call<SubmitOutcome>("submit_job", { req, onProgress: channel });
  },
  downloadResults: (jobId: string, dir: string) =>
    call<Manifest>("download_results", { jobId, dir }),
};

/** 128-bit random hex key; one per submission, reused when that submission is retried. */
export function newIdempotencyKey(): string {
  const bytes = new Uint8Array(16);
  crypto.getRandomValues(bytes);
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}
