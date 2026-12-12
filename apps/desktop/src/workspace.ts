import { createContext, useContext } from "react";
import type { HostInfo, IdentityMeta, LocalStatus, NodeList } from "./ipc";
import type { Remote } from "./hooks";

/** Shared state of the signed-in shell: local status, live node list and the event tick. */
export interface Workspace {
  host: HostInfo | undefined;
  status: LocalStatus;
  identity: IdentityMeta;
  isOwner: boolean;
  nodes: Remote<NodeList>;
  /** Increments whenever the coordinator reports new events; pages refetch on change. */
  tick: number;
  nodeName: (id: string) => string | undefined;
  reloadStatus: () => Promise<void>;
}

export const WorkspaceContext = createContext<Workspace | null>(null);

export function useWorkspace(): Workspace {
  const w = useContext(WorkspaceContext);
  if (!w) throw new Error("useWorkspace outside WorkspaceContext");
  return w;
}
