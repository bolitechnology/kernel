// SPDX-License-Identifier: MIT OR Apache-2.0
// Descriptors for the trusted view: what a person is shown about a request that needs their decision.
//
// A descriptor lists labelled fields; each field points into the transaction the receipt signed
// (RFC 6901 pointer), so the lines on screen are read from signed bytes, never from the page that
// hosts the view. A receipt names its descriptor by hash. The kernel defines the shape and the hash;
// which descriptors exist is a product's business.

import { canonicalJson, sha256Hex } from "../common/canonical.ts";

export interface DescriptorField { label: string; pointer: string; format?: "text" | "amount"; currency_pointer?: string }
export interface Descriptor { id: string; title: string; fields: DescriptorField[] }

export const descriptorSha256 = (d: Descriptor): string => sha256Hex(canonicalJson(d));
