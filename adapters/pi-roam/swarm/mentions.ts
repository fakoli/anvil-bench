/**
 * Deterministic `@mention` extractor for Agent Message Board posts.
 *
 * Matches `@[a-z0-9][a-z0-9_-]{0,31}` handles (including `@all` and
 * `@coordinator`), preserves first-appearance order, deduplicates, and
 * excludes email addresses such as `alice@example.test`.
 */

export const MENTION_HANDLE_PATTERN = /^[a-z0-9][a-z0-9_-]{0,31}$/;
export const MENTION_ALL = "all";
export const MENTION_COORDINATOR = "coordinator";

const MENTION_SCAN_REGEX = /@([a-z0-9][a-z0-9_-]{0,31})/g;
const PRECEDING_EMAIL_CHAR = /[A-Za-z0-9._%+@-]/;
const TRAILING_HANDLE_CHAR = /[A-Za-z0-9_@-]/;

/**
 * Returns true if `handle` (without leading `@`) is a valid mention/member handle.
 */
export function isValidMentionHandle(handle: string): boolean {
  return MENTION_HANDLE_PATTERN.test(handle);
}

interface MentionSpan {
  start: number;
  end: number;
  handle: string;
  token: string;
}

export function scanMentionSpans(body: string): MentionSpan[] {
  if (typeof body !== "string" || body.length === 0) {
    return [];
  }
  const spans: MentionSpan[] = [];
  MENTION_SCAN_REGEX.lastIndex = 0;
  let match: RegExpExecArray | null;
  while ((match = MENTION_SCAN_REGEX.exec(body)) !== null) {
    const startIndex = match.index;
    const token = match[0];
    const handle = match[1];
    const endIndex = startIndex + token.length;

    if (startIndex > 0) {
      const prevChar = body[startIndex - 1];
      if (PRECEDING_EMAIL_CHAR.test(prevChar)) {
        continue;
      }
    }

    if (endIndex < body.length) {
      const nextChar = body[endIndex];
      if (TRAILING_HANDLE_CHAR.test(nextChar)) {
        continue;
      }
    }

    spans.push({ start: startIndex, end: endIndex, handle, token });
  }
  return spans;
}

// Keep this dependency-free so the standalone daemon and web composer use the same routing rules.
function messageProse(body: string): string {
  let fence = "";
  const lines = body.split("\n").map(line => {
    const marker = /^ {0,3}(`{3,}|~{3,})/.exec(line);
    if (fence) {
      if (marker?.[1].startsWith(fence) && !line.slice(marker[0].length).trim()) fence = "";
      return "";
    }
    if (marker && !(marker[1][0] === "`" && line.slice(marker[0].length).includes("`"))) {
      fence = marker[1];
      return "";
    }
    return line;
  });
  return lines.join("\n")
    .replace(/(?<!`)(`+)(?!`)[\s\S]*?(?<!`)\1(?!`)/g, " ")
    .replace(/\]\((?:[^()\\\n]|\\.|\((?:[^()\\\n]|\\.)*\))*\)/g, " ")
    .replace(/https?:\/\/[^\s]+/gi, " ");
}

/**
 * Extracts unique `@mention` handles (without leading `@`) in first-seen order.
 *
 * Excludes:
 * - email addresses or user@host tokens where `@` is preceded by
 *   `[A-Za-z0-9._%+-@]` (e.g., `alice@example.test`, `a.b+tag@bench.example.test`,
 *   `@@verifier`)
 * - over-long or mixed-case tokens where the matched handle is immediately
 *   followed by `[A-Za-z0-9_-@]` (e.g., `@handleWithMoreThan32Characters...`,
 *   `@alice@example.test`, `@implOne`)
 */
export function extractMentions(body: string): string[] {
  if (typeof body !== "string" || body.length === 0) {
    return [];
  }

  const mentions = new Set(scanMentionSpans(messageProse(body)).map(span => span.handle));
  return [...mentions];
}

/**
 * Returns true when `mentions` targets `memberName` directly or via `@all`.
 */
export function mentionsTargetMember(
  mentions: readonly string[],
  memberName: string,
): boolean {
  return mentions.includes(MENTION_ALL) || mentions.includes(memberName);
}
