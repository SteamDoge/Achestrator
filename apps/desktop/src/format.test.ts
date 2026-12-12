import { describe, expect, it } from "vitest";
import { makeT } from "./i18n";
import type { NodeView } from "./ipc";
import {
  buildPlacement,
  errorTitle,
  formatBytes,
  jobTone,
  nodeStatus,
  notReadyText,
  placementText,
  progressText,
  roleText,
  waitingReasonText,
} from "./format";

const zh = makeT("zh-CN");
const en = makeT("en");

function node(p: Partial<NodeView>): NodeView {
  return {
    id: "n-1",
    name: "desk",
    roles: ["compute"],
    online: true,
    accepting: true,
    slots: 2,
    active_leases: 0,
    last_seen: "2026-12-01T00:00:00Z",
    capabilities: null,
    not_ready: [],
    ...p,
  };
}

describe("nodeStatus", () => {
  it("prioritises reachability, then pause, then capacity", () => {
    expect(nodeStatus(node({}))).toBe("ready");
    expect(nodeStatus(node({ active_leases: 1 }))).toBe("running");
    expect(nodeStatus(node({ active_leases: 2 }))).toBe("busy");
    expect(nodeStatus(node({ accepting: false, active_leases: 1 }))).toBe("paused");
    expect(nodeStatus(node({ online: false, accepting: false }))).toBe("offline");
    expect(nodeStatus(node({ online: false, last_seen: null }))).toBe("never_connected");
    expect(nodeStatus(node({ slots: 0 }))).toBe("no_slots");
  });
});

describe("waitingReasonText", () => {
  const names: Record<string, string> = { "d-abc": "家庭台式机", "d-xyz": "laptop" };
  const lookup = (id: string) => names[id];

  it("names the node in node-scoped reasons", () => {
    expect(waitingReasonText("node_offline:d-abc", lookup, zh)).toBe("家庭台式机 失联");
    expect(waitingReasonText("node_paused:d-xyz", lookup, en)).toBe("laptop is paused");
    expect(waitingReasonText("node_busy:d-xyz", lookup, en)).toBe("all slots on laptop are busy");
    expect(waitingReasonText("template_unsupported:d-abc", lookup, en)).toBe(
      "家庭台式机 does not support this job template",
    );
  });

  it("falls back to the id for unknown nodes and handles bare codes", () => {
    expect(waitingReasonText("node_revoked:d-gone", lookup, en)).toBe(
      "d-gone was revoked or is no longer a compute node",
    );
    expect(waitingReasonText("no_compute_nodes", lookup, zh)).toBe("工作区里还没有计算节点");
    expect(waitingReasonText("retry_backoff", lookup, en)).toBe(
      "failed shards are waiting for their retry delay",
    );
  });

  it("keeps unknown codes visible instead of hiding them", () => {
    expect(waitingReasonText("disk_full:d-abc", lookup, en)).toBe("other reason (disk_full:d-abc)");
  });
});

describe("notReadyText", () => {
  it("translates known codes and shows unknown ones", () => {
    expect(notReadyText("busy", zh)).toBe("所有槽都在执行");
    expect(notReadyText("weird", en)).toBe("unknown reason (weird)");
  });
});

describe("formatting", () => {
  it("formats bytes in binary units and marks unknown values", () => {
    expect(formatBytes(512, en)).toBe("512 B");
    expect(formatBytes(12 * 1024 ** 3, en)).toBe("12.0 GiB");
    expect(formatBytes(null, zh)).toBe("未提供");
    expect(formatBytes(undefined, en)).toBe("not provided");
  });

  it("shows progress as succeeded over total", () => {
    expect(
      progressText({ counts: { queued: 1, active: 1, succeeded: 7, failed: 1, cancelled: 0 } }),
    ).toBe("7/10");
  });

  it("labels placements with node names", () => {
    const lookup = (id: string) => (id === "a" ? "Alpha" : undefined);
    expect(placementText({ mode: "auto" }, lookup, en)).toBe("Auto");
    expect(placementText({ mode: "pinned", node: "a" }, lookup, zh)).toBe("指定：Alpha");
    expect(placementText({ mode: "pool", nodes: ["a", "b"] }, lookup, en)).toBe("Pool: Alpha, b");
  });

  it("shows owner without the implied manage role", () => {
    expect(roleText(["owner", "manage", "compute"], en)).toBe("Owner · Compute");
  });

  it("maps states to tones", () => {
    expect(jobTone("succeeded")).toBe("ok");
    expect(jobTone("failed")).toBe("bad");
    expect(jobTone("leased")).toBe("busy");
  });

  it("translates host error codes with a generic fallback", () => {
    expect(errorTitle({ code: "unreachable", message: "x" }, en)).toBe("Cannot reach the coordinator");
    expect(errorTitle({ code: "something_new", message: "x" }, zh)).toBe("操作失败");
  });
});

describe("buildPlacement", () => {
  it("requires a target for pinned and pool", () => {
    expect(buildPlacement("auto", "", [])).toEqual({ mode: "auto" });
    expect(buildPlacement("pinned", "", [])).toBeNull();
    expect(buildPlacement("pinned", "n1", [])).toEqual({ mode: "pinned", node: "n1" });
    expect(buildPlacement("pool", "", [])).toBeNull();
    expect(buildPlacement("pool", "", ["a", "a", "b"])).toEqual({ mode: "pool", nodes: ["a", "b"] });
  });
});
