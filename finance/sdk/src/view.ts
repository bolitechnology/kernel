// SPDX-License-Identifier: MIT OR Apache-2.0
/// <reference lib="dom" />
// Boli's trusted view for a page that uses the SDK. The helper itself (frame attributes, messages, the checks of
// the signed decision) is the kernel's: vendor/kernel/trusted-view/host, protocol in spec/TRUSTED-VIEW.md of the
// kernel. This file adds Boli's defaults: where Boli's view is served and what its frame is called.
//
//   const out = await openTrustedView({ container, request });   // request: what the service signed
//   if (out.decision === "approved") { ...continue, for example with the passkey step... }

import { openTrustedView as openView, type OpenOptions as ViewOpenOptions, type ViewDecision } from "../../../trusted-view/host/view.ts";

export * from "../../../trusted-view/host/view.ts";

export const DEFAULT_VIEW_ORIGIN = "https://view.boli.technology";

export type OpenOptions = Omit<ViewOpenOptions, "viewOrigin"> & {
  /** Where the view is served from; the page accepts messages from nowhere else. Boli's production view when absent. */
  viewOrigin?: string;
};

/** Shows Boli's view in a frame, sends the request, and resolves with the verified decision. Rejects if anything does not check out. */
export function openTrustedView(opts: OpenOptions): Promise<ViewDecision> {
  return openView({ title: "Boli trusted view", ...opts, viewOrigin: opts.viewOrigin ?? DEFAULT_VIEW_ORIGIN });
}
