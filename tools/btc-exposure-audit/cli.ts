// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright 2026 Boli and contributors.
//
//   node --experimental-strip-types tools/btc-exposure-audit/cli.ts [--json] [file]    (stdin when no file)
import { readFileSync } from "node:fs";
import { audit, parseLines, table } from "./audit.ts";

const args = process.argv.slice(2);
const json = args.includes("--json");
const file = args.find((a) => !a.startsWith("--"));
if (args.includes("--help")) { console.log("usage: cli.ts [--json] [file]   lines: <address-or-script-hex> [spent_before] [boli_vault]"); process.exit(0); }
const text = readFileSync(file ?? 0, "utf8");
const rs = parseLines(text).map((e) => audit(e.input, e.flags));
console.log(json ? JSON.stringify(rs, null, 2) : table(rs));
process.exit(rs.some((r) => r.exposure === "INVALID") ? 1 : 0);
