import { createHash } from "node:crypto";
import { closeSync, constants, existsSync, fstatSync, openSync, readdirSync, readSync, realpathSync, statSync } from "node:fs";
import { homedir } from "node:os";
import { basename, isAbsolute, join, relative, resolve, sep } from "node:path";
import { expandHomePath } from "./path-utils.js";

export interface DiscoveredSkill {
  name: string;
  description: string;
  path: string;
}

export interface SkillsDiscoveryConfig {
  enabled: boolean;
  paths: string[];
}

const MAX_DESCRIPTION_CHARS = 160;
const MAX_SKILL_NAME_CHARS = 64;
const DEFAULT_MAX_SKILLS_PROMPT_CHARS = 4_500;
// Safety cap in UTF-8 bytes even when maxPromptChars is 0, matching RepoInstructionTracker's budget.
export const MAX_SKILLS_PROMPT_BYTES = 64 * 1024;
const MAX_SKILL_FILE_BYTES = 256 * 1024;
const SAFE_SKILL_NAME = /^[A-Za-z0-9._-]{1,64}$/;
const CONTROL_CHARS = /[\x00-\x1f\x7f]/;
const CONTROL_CHARS_GLOBAL = /[\x00-\x1f\x7f]+/g;

function isInsideRoot(root: string, target: string): boolean {
  const rel = relative(root, target);
  return rel === "" || (!rel.startsWith(`..${sep}`) && rel !== ".." && !isAbsolute(rel));
}

function sanitizeSkillName(candidate: string, fallbackDir: string): string {
  const trimmed = candidate.trim();
  if (SAFE_SKILL_NAME.test(trimmed)) return trimmed;
  if (SAFE_SKILL_NAME.test(fallbackDir)) return fallbackDir;
  const suffix = createHash("sha256").update(fallbackDir).digest("hex").slice(0, 8);
  const cleaned = fallbackDir
    .replace(/[^A-Za-z0-9._-]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, MAX_SKILL_NAME_CHARS - suffix.length - 1);
  return cleaned ? `${cleaned}-${suffix}` : `skill-${suffix}`;
}

/** Reads a regular SKILL.md inside rootReal up to MAX_SKILL_FILE_BYTES; refuses symlinks outside root, FIFOs, and oversized files. */
function readSkillFileInside(rootReal: string, skillFile: string): string | undefined {
  let real: string;
  try {
    real = realpathSync(skillFile);
  } catch {
    return undefined;
  }
  if (!isInsideRoot(rootReal, real)) return undefined;

  // Open with O_NONBLOCK so a FIFO swapped in between realpath and open never blocks the event loop.
  let fd: number | undefined;
  try {
    fd = openSync(real, constants.O_RDONLY | constants.O_NONBLOCK);
    const info = fstatSync(fd);
    if (!info.isFile() || info.size > MAX_SKILL_FILE_BYTES) return undefined;
    const buf = Buffer.alloc(Math.min(info.size, MAX_SKILL_FILE_BYTES) + 1);
    let filled = 0;
    while (filled < buf.length) {
      const n = readSync(fd, buf, filled, buf.length - filled, filled);
      if (n === 0) break;
      filled += n;
    }
    if (filled > MAX_SKILL_FILE_BYTES) return undefined;
    return buf.subarray(0, filled).toString("utf8");
  } catch {
    return undefined;
  } finally {
    if (fd !== undefined) {
      try {
        closeSync(fd);
      } catch {
        // ignore close error
      }
    }
  }
}

export function discoverLocalSkills(config: SkillsDiscoveryConfig): DiscoveredSkill[] {
  if (!config.enabled) return [];

  // When paths are configured explicitly, scan only those roots (never auto-add writable home dirs).
  const home = homedir();
  const candidates = config.paths.length > 0
    ? config.paths.map((p) => resolve(expandHomePath(p)))
    : [
        join(home, ".agents", "skills"),
        join(home, ".claude", "skills"),
        join(home, ".codex", "skills"),
        join(home, ".gemini-workspace", "skills"),
      ];

  const visitedDirs = new Set<string>();
  const skillsByName = new Map<string, DiscoveredSkill>();

  for (const root of candidates) {
    if (!existsSync(root)) continue;
    let rootReal: string;
    try {
      rootReal = realpathSync(root);
      if (!statSync(rootReal).isDirectory()) continue;
    } catch {
      continue;
    }
    if (visitedDirs.has(rootReal)) continue;
    visitedDirs.add(rootReal);

    let entries: string[];
    try {
      entries = readdirSync(rootReal).sort();
    } catch {
      continue;
    }

    for (const entry of entries) {
      if (entry.startsWith(".") || CONTROL_CHARS.test(entry)) continue;
      const skillDir = join(root, entry);
      try {
        const dirReal = realpathSync(skillDir);
        if (!isInsideRoot(rootReal, dirReal) || !statSync(dirReal).isDirectory()) continue;
      } catch {
        continue;
      }

      const skillFile = join(skillDir, "SKILL.md");
      const raw = readSkillFileInside(rootReal, skillFile);
      if (raw === undefined) continue;

      try {
        const parsed = parseSkillMarkdown(raw, basename(skillDir), skillFile);
        if (!skillsByName.has(parsed.name)) {
          skillsByName.set(parsed.name, parsed);
        }
      } catch {
        // Ignore malformed SKILL.md files so startup never fails.
      }
    }
  }

  return [...skillsByName.values()];
}

/** maxChars 0 lists skills up to the 64 KiB UTF-8 byte cap; otherwise stops before maxChars or 64 KiB. */
export function formatSkillsForInstructions(
  skills: readonly DiscoveredSkill[],
  maxChars: number = DEFAULT_MAX_SKILLS_PROMPT_CHARS,
  maxBytes: number = MAX_SKILLS_PROMPT_BYTES,
): string {
  if (skills.length === 0) return "";

  const lines: string[] = [
    "Available skills (when a task matches a skill, read its SKILL.md with read_file first):",
  ];
  let totalChars = lines[0]!.length;
  let totalBytes = Buffer.byteLength(lines[0]!, "utf8");
  let omitted = 0;

  for (let i = 0; i < skills.length; i += 1) {
    const skill = skills[i]!;
    const cleanDesc = skill.description.replace(CONTROL_CHARS_GLOBAL, " ").replace(/\s+/g, " ").trim();
    const desc = cleanDesc.length > MAX_DESCRIPTION_CHARS
      ? `${cleanDesc.slice(0, MAX_DESCRIPTION_CHARS - 1)}…`
      : cleanDesc;
    const line = desc
      ? `- ${skill.name} (${skill.path}): ${desc}`
      : `- ${skill.name} (${skill.path})`;
    const lineBytes = Buffer.byteLength(line, "utf8");
    const overChars = maxChars > 0 && totalChars + line.length + 1 > maxChars;
    const overBytes = maxBytes > 0 && totalBytes + lineBytes + 1 > maxBytes;
    if (overChars || overBytes) {
      omitted = skills.length - i;
      break;
    }
    lines.push(line);
    totalChars += line.length + 1;
    totalBytes += lineBytes + 1;
  }

  if (omitted > 0) {
    const note = `(${omitted} more skills omitted to stay within the prompt limit)`;
    const noteBytes = Buffer.byteLength(note, "utf8");
    while (lines.length > 1 && maxBytes > 0 && totalBytes + noteBytes + 1 > maxBytes) {
      const removed = lines.pop()!;
      totalBytes -= Buffer.byteLength(removed, "utf8") + 1;
      omitted += 1;
    }
    lines.push(`(${omitted} more skills omitted to stay within the prompt limit)`);
  }

  return lines.join("\n");
}

function parseSkillMarkdown(raw: string, fallbackName: string, skillPath: string): DiscoveredSkill {
  const normalized = raw.replace(/\r\n/g, "\n");
  if (!normalized.startsWith("---\n")) {
    return {
      name: sanitizeSkillName(fallbackName, fallbackName),
      description: firstParagraph(normalized).replace(/\s+/g, " ").trim(),
      path: skillPath,
    };
  }

  const endIdx = normalized.indexOf("\n---\n", 4);
  if (endIdx < 0) {
    return {
      name: sanitizeSkillName(fallbackName, fallbackName),
      description: firstParagraph(normalized).replace(/\s+/g, " ").trim(),
      path: skillPath,
    };
  }

  const frontmatter = normalized.slice(4, endIdx);
  const body = normalized.slice(endIdx + 5);
  let name = fallbackName;
  let description = "";

  const lines = frontmatter.split("\n");
  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i]!;
    const match = line.match(/^([A-Za-z0-9_-]+):\s*(.*)$/);
    if (!match) continue;
    const key = match[1]!;
    let value = match[2]!.trim();

    if (value === "|" || value === ">" || value === "|-" || value === ">-") {
      const blockLines: string[] = [];
      while (i + 1 < lines.length && /^\s+/.test(lines[i + 1]!)) {
        i += 1;
        blockLines.push(lines[i]!.trim());
      }
      value = blockLines.join(" ");
    } else {
      value = stripQuotes(value);
    }

    if (key === "name" && value) name = value;
    if (key === "description" && value) description = value;
  }

  if (!description) {
    description = firstParagraph(body);
  }

  return {
    name: sanitizeSkillName(name, fallbackName),
    description: description.replace(/\s+/g, " ").trim(),
    path: skillPath,
  };
}

function stripQuotes(s: string): string {
  if ((s.startsWith("\"") && s.endsWith("\"")) || (s.startsWith("'") && s.endsWith("'"))) {
    return s.slice(1, -1);
  }
  return s;
}

function firstParagraph(text: string): string {
  for (const line of text.split("\n")) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith("#")) continue;
    return trimmed;
  }
  return "";
}
