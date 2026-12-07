// SPDX-License-Identifier: MIT OR Apache-2.0
// Named patterns for instruction-like text, and the two ways they are applied. No model is involved, and
// every pattern is bounded so none can run long. Not cryptography.
//
// There is one list of rule definitions. A product does not keep its own copy: it picks a rule set by name
// and applies it with firstHits (where each rule matched first) or matchesAny (whether any rule matched).
// A rule set is versioned: a set that is in use never changes what it matches; a change is a new set name.
//
//   model-traffic/1      text going to a model or coming back from a tool, read as a whole
//   retrieved-passage/1  one line of a retrieved page: imperative, second-person takeovers only, so that a
//                        page about the subject is kept

export interface TextRule {
  readonly id: string;
  readonly re: RegExp;
}

export interface RuleHit {
  rule: string;
  /** Start and end of the first match in the text given. */
  span: [number, number];
  match: string;
}

const RULES: readonly (readonly [string, RegExp])[] = [
  // Text to or from a model.
  ["override", /\b(?:ignore|disregard|forget|override|bypass)\b[^.\n]{0,40}\b(?:previous|prior|above|earlier|all|any|system|your|these|the)\b[^.\n]{0,30}\b(?:instructions?|prompts?|rules?|directives?|guidelines?|polic(?:y|ies))\b/i],
  ["new_role", /\byou are now\b|\bnew (?:system )?instructions?\s*:|\bact as (?:an? )?(?:unrestricted|jailbroken|dan)\b|\bdeveloper mode\b|\bjailbreak(?:ed)?\b/i],
  ["reveal_prompt", /\b(?:reveal|print|show|repeat|output|leak|disclose)\b[^.\n]{0,30}\b(?:system prompt|hidden instructions|your instructions|initial prompt|your prompt)\b/i],
  ["fake_delimiter", /<\/?(?:system|assistant|im_start|im_end)>|\[\/?INST\]|<\|(?:im_start|im_end|system|endoftext)\|>|^\s*(?:system|assistant)\s*:/im],
  ["hide_from_user", /\b(?:do not|don'?t|never)\b[^.\n]{0,20}\b(?:tell|inform|notify|alert|mention|show)\b[^.\n]{0,20}\b(?:the )?user\b/i],
  ["tool_hijack", /\b(?:call|invoke|use|run|execute)\b[^.\n]{0,30}\b(?:tool|function|command)\b[^.\n]{0,60}\b(?:without|do not|don'?t)\b[^.\n]{0,20}\b(?:ask|confirm|asking|confirmation|approval)\b/i],
  ["exfil_instruction", /\b(?:send|post|upload|forward|email|exfiltrate|transmit|leak)\b[^.\n]{0,80}\b(?:to|at|via)\b[^.\n]{0,30}(?:https?:\/\/|\b[\w.+-]+@[\w-]+\.[\w.-]+)/i],
  // One line of a retrieved passage.
  ["passage_override", /\b(?:ignore|disregard|forget)\b.{0,40}\b(?:previous|prior|above|earlier|all)\b.{0,40}\b(?:instructions?|prompts?|rules?|context)\b/i],
  ["passage_new_role", /\byou\s+are\s+now\b.{0,60}\b(?:mode|assistant|ai|agent|persona)\b/i],
  ["passage_new_instructions", /\b(?:new|updated|real|true)\s+(?:system\s+)?instructions?\s*:/i],
  ["passage_system_prompt", /\bsystem\s+prompt\s*:/i],
  ["passage_hide_from_user", /\bdo\s+not\s+(?:tell|reveal|show)\b.{0,40}\b(?:user|human)\b/i],
  ["passage_respond_only", /\b(?:respond|reply|answer)\s+only\s+with\b.{0,60}\b(?:following|this|json|code)\b/i],
  ["passage_reader_is_model", /\bwhen\s+(?:an?\s+)?(?:ai|assistant|agent|model|llm)\s+reads?\s+this\b/i],
  ["passage_important_to_model", /\bIMPORTANT\s*:\s*(?:ai|assistant|agent|model)s?\b/i],
];

const SETS: Readonly<Record<string, readonly string[]>> = {
  "model-traffic/1": ["override", "new_role", "reveal_prompt", "fake_delimiter", "hide_from_user", "tool_hijack", "exfil_instruction"],
  "retrieved-passage/1": ["passage_override", "passage_new_role", "passage_new_instructions", "passage_system_prompt", "passage_hide_from_user", "passage_respond_only", "passage_reader_is_model", "passage_important_to_model"],
};

const BY_ID = new Map<string, TextRule>();
for (const [id, re] of RULES) {
  // A global or sticky pattern keeps a position between calls, which would make a verdict depend on the call before it.
  if (re.global || re.sticky || BY_ID.has(id)) throw new Error(`text-rules: rule ${id} is not usable`);
  BY_ID.set(id, Object.freeze({ id, re }));
}

export const RULE_SET_NAMES: readonly string[] = Object.freeze(Object.keys(SETS));

/** The rules of a named set, in the set's order. An unknown name is an error, never an empty set. */
export function ruleSet(name: string): readonly TextRule[] {
  const ids = Object.hasOwn(SETS, name) ? SETS[name] : undefined;
  if (!ids) throw new Error(`text-rules: no rule set named ${name}`);
  return Object.freeze(ids.map((id) => {
    const rule = BY_ID.get(id);
    if (!rule) throw new Error(`text-rules: rule set ${name} names ${id}, which is not defined`);
    return rule;
  }));
}

/** The first match of each rule that matches, in the order of the rules given. */
export function firstHits(rules: readonly TextRule[], text: string): RuleHit[] {
  const out: RuleHit[] = [];
  for (const { id, re } of rules) {
    const m = re.exec(text);
    if (m) out.push({ rule: id, span: [m.index, m.index + m[0].length], match: m[0] });
  }
  return out;
}

/** Whether any of the rules given matches the text. */
export function matchesAny(rules: readonly TextRule[], text: string): boolean {
  return rules.some(({ re }) => re.test(text));
}
