import React, { useState } from 'react';
import { Check, Copy } from 'lucide-react';
import { Button } from '@/src/components/ui/button';
import { cn } from '@/src/lib/utils';

import type { SecureCodingLanguage } from '@/src/types/vulnlens';

type HighlightLang = 'java' | 'typescript' | 'dockerfile' | 'xml' | 'json' | 'text';

const KEYWORDS = new Set([
  'import', 'export', 'from', 'const', 'let', 'var', 'function', 'async', 'await', 'return',
  'if', 'else', 'for', 'of', 'new', 'throw', 'typeof', 'public', 'private', 'static', 'final',
  'class', 'void', 'throws', 'def', 'with', 'try', 'except', 'raise', 'FROM', 'WORKDIR', 'COPY',
  'RUN', 'USER', 'EXPOSE', 'CMD', 'ENTRYPOINT', 'ARG', 'AS', 'ENV',
  'resource', 'variable', 'provider', 'data', 'module', 'locals', 'output', 'path',
  'capabilities', 'apiVersion', 'kind', 'metadata', 'spec', 'securityContext', 'true', 'false',
]);

function renderHighlightedLine(line: string, lang: HighlightLang): React.ReactNode {
  const trimmed = line.trim();
  if (
    trimmed.startsWith('//') ||
    trimmed.startsWith('#') ||
    trimmed.startsWith('<!--')
  ) {
    return <span className="text-slate-500 dark:text-slate-500 italic">{line}</span>;
  }

  if (lang === 'xml') {
    const tokens = line.split(/(<\/?[A-Za-z0-9._:-]+>|\$\{[^}]+\})/g);
    return tokens.map((tok, i) => {
      if (tok.startsWith('<') && tok.endsWith('>')) {
        return <span key={i} className="text-blue-700 dark:text-sky-400">{tok}</span>;
      }
      if (tok.startsWith('${')) {
        return <span key={i} className="text-amber-700 dark:text-amber-300">{tok}</span>;
      }
      return <span key={i} className="text-slate-800 dark:text-slate-200">{tok}</span>;
    });
  }

  if (lang === 'json') {
    const tokens = line.split(/("[^"]*")/g);
    return tokens.map((tok, i) => {
      if (tok.startsWith('"') && tok.endsWith('"')) {
        const nextTok = tokens[i + 1] || '';
        const isKey = nextTok.trim().startsWith(':');
        return (
          <span
            key={i}
            className={
              isKey
                ? 'text-blue-700 dark:text-sky-300'
                : 'text-emerald-700 dark:text-emerald-300'
            }
          >
            {tok}
          </span>
        );
      }
      return <span key={i} className="text-slate-700 dark:text-slate-300">{tok}</span>;
    });
  }

  // Generic safe tokenizer for Java / TypeScript / Python / Dockerfile
  const regex = /(@[A-Za-z0-9_]+|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|\b[A-Za-z_][A-Za-z0-9_]*\b)/g;
  const parts: React.ReactNode[] = [];
  let lastIdx = 0;
  let match: RegExpExecArray | null;
  let keyIdx = 0;

  while ((match = regex.exec(line)) !== null) {
    if (match.index > lastIdx) {
      parts.push(
        <span key={keyIdx++} className="text-slate-700 dark:text-slate-300">
          {line.slice(lastIdx, match.index)}
        </span>
      );
    }
    const token = match[0];
    if (token.startsWith('@')) {
      parts.push(
        <span key={keyIdx++} className="text-amber-700 dark:text-amber-300">
          {token}
        </span>
      );
    } else if (token.startsWith('"') || token.startsWith("'")) {
      parts.push(
        <span key={keyIdx++} className="text-emerald-700 dark:text-emerald-300">
          {token}
        </span>
      );
    } else if (KEYWORDS.has(token)) {
      parts.push(
        <span key={keyIdx++} className="text-violet-700 dark:text-violet-300 font-medium">
          {token}
        </span>
      );
    } else if (/^[A-Z][A-Za-z0-9_]*$/.test(token) && token.length > 1) {
      parts.push(
        <span key={keyIdx++} className="text-blue-700 dark:text-sky-300">
          {token}
        </span>
      );
    } else {
      parts.push(
        <span key={keyIdx++} className="text-slate-800 dark:text-slate-200">
          {token}
        </span>
      );
    }
    lastIdx = regex.lastIndex;
  }

  if (lastIdx < line.length) {
    parts.push(
      <span key={keyIdx++} className="text-slate-700 dark:text-slate-300">
        {line.slice(lastIdx)}
      </span>
    );
  }
  return parts;
}

export function CopyButton({ text, label = 'Copy' }: { text: string; label?: string }) {
  const [copied, setCopied] = useState(false);

  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(text);
      setCopied(true);
      setTimeout(() => setCopied(false), 1800);
    } catch {
      const el = document.createElement('textarea');
      el.value = text;
      document.body.appendChild(el);
      el.select();
      document.execCommand('copy');
      document.body.removeChild(el);
      setCopied(true);
      setTimeout(() => setCopied(false), 1800);
    }
  };

  return (
    <Button
      type="button"
      variant="outline"
      size="sm"
      onClick={handleCopy}
      className="h-7 px-2.5 text-[11px]"
    >
      {copied ? (
        <>
          <Check className="h-3 w-3 text-emerald-600 dark:text-emerald-400" />
          <span className="text-emerald-700 dark:text-emerald-300">Copied</span>
        </>
      ) : (
        <>
          <Copy className="h-3 w-3 text-muted-foreground" />
          <span>{label}</span>
        </>
      )}
    </Button>
  );
}

export function ManifestUpgradeDiff({
  filename,
  before,
  after,
  language = 'text',
}: {
  filename: string;
  before: string;
  after: string;
  language?: 'xml' | 'json' | 'dockerfile' | 'text' | 'gradle';
}) {
  const hlLang: HighlightLang =
    language === 'xml'
      ? 'xml'
      : language === 'json'
      ? 'json'
      : language === 'dockerfile'
      ? 'dockerfile'
      : 'text';

  const beforeLines = before.split('\n');
  const afterLines = after.split('\n');

  return (
    <div className="rounded-lg border border-border bg-slate-50 dark:bg-[#0d1117] overflow-hidden">
      <div className="flex items-center justify-between px-3.5 py-2 border-b border-border bg-muted/60 dark:bg-[#161b22]">
        <div className="flex items-center gap-2 text-xs text-muted-foreground">
          <span className="font-mono font-medium text-foreground">{filename}</span>
          <span>·</span>
          <span>Version Upgrade Diff</span>
        </div>
        <CopyButton text={after} label="Copy patched snippet" />
      </div>
      <div className="overflow-x-auto font-mono text-xs leading-6 py-2">
        {beforeLines.map((line, i) => (
          <div key={`b-${i}`} className="flex px-3.5 bg-rose-500/10 dark:bg-rose-500/15">
            <span className="w-5 shrink-0 select-none text-rose-600 dark:text-rose-400 font-semibold">
              -
            </span>
            <span className="whitespace-pre">{renderHighlightedLine(line, hlLang)}</span>
          </div>
        ))}
        {afterLines.map((line, i) => (
          <div key={`a-${i}`} className="flex px-3.5 bg-emerald-500/10 dark:bg-emerald-500/15">
            <span className="w-5 shrink-0 select-none text-emerald-600 dark:text-emerald-400 font-semibold">
              +
            </span>
            <span className="whitespace-pre">{renderHighlightedLine(line, hlLang)}</span>
          </div>
        ))}
      </div>
    </div>
  );
}

export function SideBySideCodeDiff({
  vulnerableCode,
  remediatedCode,
  language,
  compact = false,
}: {
  vulnerableCode: string;
  remediatedCode: string;
  language: SecureCodingLanguage;
  compact?: boolean;
}) {
  const hlLang: HighlightLang =
    language === 'java-spring'
      ? 'java'
      : language === 'typescript-node'
      ? 'typescript'
      : language === 'python-api'
      ? 'typescript'
      : 'dockerfile';

  const vulnLines = vulnerableCode.split('\n');
  const safeLines = remediatedCode.split('\n');

  return (
    <div className={cn('grid gap-4', compact ? 'grid-cols-1' : 'grid-cols-1 xl:grid-cols-2')}>
      <div className="rounded-lg border border-rose-200 dark:border-rose-500/30 bg-slate-50 dark:bg-[#0d1117] overflow-hidden flex flex-col">
        <div className="flex items-center justify-between px-3.5 py-2 border-b border-rose-200/80 dark:border-border bg-rose-50/80 dark:bg-rose-950/25">
          <span className="text-xs font-semibold text-rose-700 dark:text-rose-300">
            Vulnerable Pattern
          </span>
          <span className="font-mono text-[11px] text-rose-600/80 dark:text-rose-400/80">
            Insecure Implementation
          </span>
        </div>
        <div className="overflow-x-auto py-2.5 font-mono text-[12px] leading-6 flex-1">
          {vulnLines.map((line, i) => (
            <div key={i} className="flex px-3 hover:bg-rose-500/5">
              <span className="w-7 shrink-0 select-none text-right pr-3 text-slate-400 dark:text-slate-600 tabular-nums">
                {i + 1}
              </span>
              <span className="whitespace-pre">{renderHighlightedLine(line, hlLang)}</span>
            </div>
          ))}
        </div>
      </div>

      <div className="rounded-lg border border-emerald-200 dark:border-emerald-500/30 bg-slate-50 dark:bg-[#0d1117] overflow-hidden flex flex-col">
        <div className="flex items-center justify-between px-3.5 py-2 border-b border-emerald-200/80 dark:border-border bg-emerald-50/80 dark:bg-emerald-950/25">
          <span className="text-xs font-semibold text-emerald-700 dark:text-emerald-300">
            Remediated Secure Code
          </span>
          <CopyButton text={remediatedCode} label="Copy secure code" />
        </div>
        <div className="overflow-x-auto py-2.5 font-mono text-[12px] leading-6 flex-1">
          {safeLines.map((line, i) => (
            <div key={i} className="flex px-3 hover:bg-emerald-500/5">
              <span className="w-7 shrink-0 select-none text-right pr-3 text-slate-400 dark:text-slate-600 tabular-nums">
                {i + 1}
              </span>
              <span className="whitespace-pre">{renderHighlightedLine(line, hlLang)}</span>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}
