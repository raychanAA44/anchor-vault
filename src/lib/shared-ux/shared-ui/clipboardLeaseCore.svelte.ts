/**
 * Svelte 5 Reactive Wrapper for 5-State Sole-Owner ClipboardLeaseController.
 */

import {
  sharedClipboardLease,
  type LeaseSnapshot,
} from "./clipboardLeaseCore";

const initial = sharedClipboardLease.getSnapshot();

export const sharedClipboardLeaseState = $state<LeaseSnapshot>({
  activeId: initial.activeId,
  lastRevokedId: initial.lastRevokedId,
  lastWipedId: initial.lastWipedId,
  sessionToken: initial.sessionToken,
  seq: initial.seq,
  remainingSec: initial.remainingSec,
  durationMs: initial.durationMs,
  liveAnnouncement: initial.liveAnnouncement,
});

sharedClipboardLease.subscribe((snap) => {
  sharedClipboardLeaseState.activeId = snap.activeId;
  sharedClipboardLeaseState.lastRevokedId = snap.lastRevokedId;
  sharedClipboardLeaseState.lastWipedId = snap.lastWipedId;
  sharedClipboardLeaseState.sessionToken = snap.sessionToken;
  sharedClipboardLeaseState.seq = snap.seq;
  sharedClipboardLeaseState.remainingSec = snap.remainingSec;
  sharedClipboardLeaseState.durationMs = snap.durationMs;
  sharedClipboardLeaseState.liveAnnouncement = snap.liveAnnouncement;
});

export {
  ClipboardLeaseController,
  sharedClipboardLease,
  type LeaseSnapshot,
  type SecretPillState,
} from "./clipboardLeaseCore";
