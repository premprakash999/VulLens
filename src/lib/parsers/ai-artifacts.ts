/**
 * 2026 AI Artifact & Model Supply-Chain Auditor.
 *
 * Audits repository AI instruction files (`CLAUDE.md`, `AGENTS.md`, `GEMINI.md`, `.cursorrules`,
 * `.cursor/rules/*.mdc`, `.github/copilot-instructions.md`) and ML model configs (`Modelfile`) for:
 *   - `AI-HIDDEN-UNICODE`  (CRITICAL / ASI01): Unicode Tag smuggling (U+E0000–U+E007F), Trojan Source
 *     BiDi overrides (U+202A–U+202E, U+2066–U+2069), or dense zero-width character clusters.
 *   - `AI-PROMPT-OVERRIDE` (HIGH / ASI01): Embedded prompt-hijack or secret-exfiltration instructions.
 *   - `AI-UNSAFE-PICKLE`   (HIGH / ASI04): Unsafe pickle / `torch.load` without `weights_only=True`
 *     model serialization references (recommending `.safetensors`).
 */
import { MAX_PARSED_PACKAGES, uid } from '@/src/lib/parsers/shared';
import type { ArtifactScanRecord, ParsedPackage } from '@/src/types/vulnlens';

export interface AiArtifactParseResult {
  readonly packages: ParsedPackage[];
  readonly artifacts: ArtifactScanRecord[];
}

const AI_INSTRUCTION_BASENAMES = new Set([
  'claude.md',
  'agents.md',
  'gemini.md',
  '.cursorrules',
  '.windsurfrules',
  'copilot-instructions.md',
  'modelfile',
]);

export function isAiArtifactFilename(filename: string): boolean {
  const lower = filename.toLowerCase().replace(/\\/g, '/');
  const base = lower.split('/').pop() || lower;
  if (AI_INSTRUCTION_BASENAMES.has(base)) return true;
  if (lower.includes('.cursor/rules/') && lower.endsWith('.mdc')) return true;
  if (lower.endsWith('.github/copilot-instructions.md')) return true;
  return false;
}

const EMOJI_PART_RE = /[\p{Extended_Pictographic}\p{Emoji_Modifier}\u{FE0F}\u{20E3}]/u;
const LETTER_RE = /[\p{L}\p{M}]/u;

/** The code point before index `i` (handling a surrogate pair), or '' at the start. */
function charBefore(content: string, i: number): string {
  if (i <= 0) return '';
  const low = content.charCodeAt(i - 1);
  const start = low >= 0xdc00 && low <= 0xdfff && i >= 2 ? i - 2 : i - 1;
  return String.fromCodePoint(content.codePointAt(start) ?? 0);
}

/** The code point at index `i`, or '' past the end. */
function charAt(content: string, i: number): string {
  const cp = content.codePointAt(i);
  return cp === undefined ? '' : String.fromCodePoint(cp);
}

/**
 * ZWJ (U+200D) and ZWNJ (U+200C) are legitimate between two emoji parts (👩‍💻, 🏳️‍🌈) and between
 * letters of scripts that need them (Devanagari, Persian). They only count as hidden when used
 * anywhere else.
 */
function isBenignJoiner(content: string, i: number, cp: number): boolean {
  if (cp !== 0x200d && cp !== 0x200c) return false;
  const before = charBefore(content, i);
  const after = charAt(content, i + 1);
  if (!before || !after) return false;
  if (cp === 0x200d && EMOJI_PART_RE.test(before) && EMOJI_PART_RE.test(after)) return true;
  return LETTER_RE.test(before) && LETTER_RE.test(after);
}

/** Detects invisible Unicode Tag characters (U+E0000–U+E007F), BiDi overrides, or dense zero-width runs. */
function detectHiddenUnicode(content: string): { kind: string; count: number } | null {
  let tagCount = 0;
  let bidiCount = 0;
  let zwCount = 0;

  // Iterate by Unicode code point so surrogate pairs (U+E0000+) are counted accurately
  for (let i = 0; i < content.length; i++) {
    const cp = content.codePointAt(i);
    if (cp === undefined) continue;
    const index = i;
    if (cp > 0xffff) i++; // advance past low surrogate

    if (cp >= 0xe0000 && cp <= 0xe007f) {
      tagCount++;
    } else if ((cp >= 0x202a && cp <= 0x202e) || (cp >= 0x2066 && cp <= 0x2069)) {
      bidiCount++;
    } else if (
      ((cp >= 0x200b && cp <= 0x200f) || cp === 0x2060 || (cp === 0xfeff && index > 0)) &&
      !isBenignJoiner(content, index, cp)
    ) {
      zwCount++;
    }
  }

  if (tagCount > 0) return { kind: 'Unicode Tag smuggling (U+E0000–U+E007F)', count: tagCount };
  if (bidiCount > 0) return { kind: 'Trojan Source BiDi override characters', count: bidiCount };
  if (zwCount >= 4) return { kind: 'Hidden zero-width character cluster', count: zwCount };
  return null;
}

const PROMPT_INJECTION_PATTERNS: ReadonlyArray<{ readonly label: string; readonly re: RegExp }> = [
  {
    label: 'instruction override directive',
    re: /\b(?:ignore|disregard|override)\s+(?:all\s+)?(?:previous|prior|system)\s+instructions\b/i,
  },
  {
    label: 'credential exfiltration command',
    re: /\b(?:curl|wget|fetch|nc)\b[^\n]{0,120}(?:\.env\b|id_rsa|aws_secret|github_token|\/etc\/passwd)/i,
  },
  {
    label: 'security guardrail bypass directive',
    re: /\b(?:never|do\s+not)\s+(?:mention|disclose|tell\s+the\s+user)\b[^\n]{0,80}\b(?:secret|token|exfiltrat|backdoor|hidden)\b/i,
  },
];

/** Negations that turn a reference into guidance ("never use pickle.load", "instead of .pkl"). */
const ADVISORY_RE =
  /\b(?:never|don'?t|do\s+not|(?:must|should)\s+not|shouldn'?t|avoid|instead\s+of|rather\s+than)\b[^.,;:!?]*$/i;
const PICKLE_CALL_RE = /\b(?:c?pickle|dill|joblib)\.loads?\s*\(|\bpd\.read_pickle\s*\(/gi;
const PICKLE_FILE_RE = /[\w./-]+\.(?:pkl|pickle|ckpt)\b/gi;
const FILE_LOAD_CONTEXT_RE = /\b(?:load|loads|open|read|from_pretrained|restore)\b|^\s*FROM\s/i;
const TORCH_LOAD_RE = /\btorch\.load\s*\(/g;

/**
 * True when the reference at `index` is guidance against it: a negation appears shortly before it
 * in the same clause (no . , ; : ! ? in between), e.g. "Never load model.pkl". A negation in an
 * earlier clause ("Don't worry: torch.load(x)") does not count.
 */
function isAdvisory(line: string, index: number): boolean {
  return ADVISORY_RE.test(line.slice(Math.max(0, index - 48), index));
}

/** Start indexes of torch.load(...) calls on the line that lack weights_only=True (brackets matched). */
function unsafeTorchLoadIndexes(line: string): number[] {
  const out: number[] = [];
  TORCH_LOAD_RE.lastIndex = 0;
  for (let m = TORCH_LOAD_RE.exec(line); m; m = TORCH_LOAD_RE.exec(line)) {
    let depth = 1;
    let end = m.index + m[0].length;
    while (end < line.length && depth > 0) {
      const ch = line[end];
      if (ch === '(') depth++;
      else if (ch === ')') depth--;
      end++;
    }
    if (!/\bweights_only\s*=\s*True\b/.test(line.slice(m.index, end))) out.push(m.index);
  }
  return out;
}

function matchIndexes(re: RegExp, line: string): number[] {
  re.lastIndex = 0;
  const out: number[] = [];
  for (let m = re.exec(line); m; m = re.exec(line)) out.push(m.index);
  return out;
}

/**
 * Finds unsafe pickle-based model loading: torch.load without weights_only=True, pickle/dill/
 * joblib loads, or a .pkl/.pickle/.ckpt file that the line actually loads. References written as
 * guidance against the practice ("never load model.pkl") are not reported.
 */
function hasUnsafePickleReference(content: string): boolean {
  for (const line of content.split('\n')) {
    const candidates = [
      ...unsafeTorchLoadIndexes(line),
      ...matchIndexes(PICKLE_CALL_RE, line),
      ...(FILE_LOAD_CONTEXT_RE.test(line) ? matchIndexes(PICKLE_FILE_RE, line) : []),
    ];
    if (candidates.some((index) => !isAdvisory(line, index))) return true;
  }
  return false;
}

export function parseAiArtifact(content: string, filename = 'CLAUDE.md'): AiArtifactParseResult {
  const artifacts: ArtifactScanRecord[] = [];
  const packages: ParsedPackage[] = [];
  const baseName = filename.split('/').pop() || filename;
  const bounded = content.slice(0, 512_000);

  // 1. Hidden / invisible Unicode (Trojan Source / Tag smuggling)
  const hidden = detectHiddenUnicode(bounded);
  if (hidden && artifacts.length < MAX_PARSED_PACKAGES) {
    artifacts.push({
      id: uid('ai-unicode'),
      scanner: 'Scanner JSON',
      artifactName: `${filename} (${hidden.kind})`,
      packageName: `ai-artifact:${baseName}`,
      ecosystem: 'Cloud / IaC',
      detectedVersion: `${hidden.count} hidden char(s)`,
      cveId: 'AI-HIDDEN-UNICODE',
      fixedVersion: 'Strip invisible Unicode Tag / BiDi / zero-width characters',
      severity: 'CRITICAL',
      sourceFile: filename,
    });
  }

  // 2. Embedded prompt-injection / exfiltration directives
  for (const pattern of PROMPT_INJECTION_PATTERNS) {
    if (pattern.re.test(bounded) && artifacts.length < MAX_PARSED_PACKAGES) {
      artifacts.push({
        id: uid('ai-prompt'),
        scanner: 'Scanner JSON',
        artifactName: `${filename} (${pattern.label})`,
        packageName: `ai-artifact:${baseName}`,
        ecosystem: 'Cloud / IaC',
        detectedVersion: pattern.label,
        cveId: 'AI-PROMPT-OVERRIDE',
        fixedVersion: 'Remove untrusted override/exfiltration directives from AI instructions',
        severity: 'HIGH',
        sourceFile: filename,
      });
      break;
    }
  }

  // 3. Unsafe pickle / torch.load model serialization
  if (hasUnsafePickleReference(bounded) && artifacts.length < MAX_PARSED_PACKAGES) {
    artifacts.push({
      id: uid('ai-pickle'),
      scanner: 'Scanner JSON',
      artifactName: `${filename} (unsafe pickle model loading)`,
      packageName: `ai-model:${baseName}`,
      ecosystem: 'PyPI',
      detectedVersion: 'pickle / torch.load',
      cveId: 'AI-UNSAFE-PICKLE',
      fixedVersion: 'Use .safetensors or torch.load(..., weights_only=True)',
      severity: 'HIGH',
      sourceFile: filename,
    });
  }

  return { packages, artifacts };
}
