/**
 * Svelte 5 Reactive Wrapper for OverlayCoordinatorCore.
 */

import {
  sharedOverlayCoordinator,
  type OverlayStackSnapshot,
} from "./OverlayCoordinator";

const initial = sharedOverlayCoordinator.getSnapshot();

export const overlayStackState = $state<OverlayStackSnapshot>({
  depth: initial.depth,
  topId: initial.topId,
  topSessionToken: initial.topSessionToken,
  stageRetreatActive: initial.stageRetreatActive,
  ids: [...initial.ids],
});

sharedOverlayCoordinator.subscribe((snap) => {
  overlayStackState.depth = snap.depth;
  overlayStackState.topId = snap.topId;
  overlayStackState.topSessionToken = snap.topSessionToken;
  overlayStackState.stageRetreatActive = snap.stageRetreatActive;
  overlayStackState.ids = [...snap.ids];
});

export {
  OverlayCoordinatorCore,
  sharedOverlayCoordinator,
  type OverlayEntry,
  type OverlayStackSnapshot,
} from "./OverlayCoordinator";
