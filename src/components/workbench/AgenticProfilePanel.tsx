import { useMemo, useState } from 'react';
import { Bot, ChevronDown, ChevronUp, Sparkles, X } from 'lucide-react';
import { Button } from '@/src/components/ui/button';
import { AGENTIC_ROLE_LABELS } from '@/src/data/agentic-packages';
import { detectAgenticComponents } from '@/src/lib/agentic-detection';
import {
  AGENTIC_METRICS,
  type AgenticMetric,
  type AgenticProfile,
  EFFECT_CLASS_LABELS,
  effectClassRange,
  explainEffectClass,
  parseAivssVector,
  toAivssVector,
  UNKNOWN_AGENTIC_PROFILE,
} from '@/src/lib/aivss';
import { cn } from '@/src/lib/utils';
import type { AgenticProfileSetting, ParsedPackage } from '@/src/types/vulnlens';

interface Props {
  readonly packages: readonly ParsedPackage[];
  readonly agenticProfile: AgenticProfileSetting | null;
  readonly onChangeAgenticProfile: (profile: AgenticProfileSetting | null) => void;
}

type ProfileKey = keyof AgenticProfile;

/** The five AIVSS labels as plain-language questions, in vector order. */
const QUESTIONS: ReadonlyArray<{ readonly key: ProfileKey; readonly metric: AgenticMetric; readonly question: string }> = [
  {
    key: 'lc',
    metric: 'LC',
    question: 'Can text from users, documents, web pages or emails steer what the AI does, such as which tool it calls?',
  },
  { key: 'cp', metric: 'CP', question: 'Does the AI remember anything from one conversation in a later one?' },
  {
    key: 'ap',
    metric: 'AP',
    question: 'Can one agent pass work or instructions to another agent, and does that agent act for someone else?',
  },
  {
    key: 'rh',
    metric: 'RH',
    question:
      'Could the AI game its own goal or score in a way that breaks a security rule, with no attacker involved?',
  },
  {
    key: 'es',
    metric: 'ES',
    question: 'How tightly are the tools, plugins and MCP servers it can call locked down?',
  },
];

const CLASS_TONE = {
  A0: 'text-emerald-700 dark:text-emerald-400',
  A1: 'text-amber-700 dark:text-amber-400',
  A2: 'text-red-700 dark:text-red-400',
  AX: 'text-muted-foreground',
} as const;

function toSetting(profile: AgenticProfile): AgenticProfileSetting {
  return { vector: toAivssVector(profile), updatedAt: new Date().toISOString() };
}

/**
 * The repo's Agentic AI profile (OWASP AIVSS v1.0): five plain-language questions, each starting
 * at "Not sure", with suggestions from the AI packages found in the repo. Nothing is answered
 * automatically: the spec requires a person to confirm each label.
 */
export function AgenticProfilePanel({ packages, agenticProfile, onChangeAgenticProfile }: Props) {
  const [questionsOpen, setQuestionsOpen] = useState(false);
  const detection = useMemo(() => detectAgenticComponents(packages), [packages]);

  const profile = useMemo<AgenticProfile | null>(() => {
    if (!agenticProfile) return null;
    const parsed = parseAivssVector(agenticProfile.vector);
    return parsed.ok ? parsed.profile : null;
  }, [agenticProfile]);

  if (packages.length === 0 && !profile) return null;

  const current = profile ?? UNKNOWN_AGENTIC_PROFILE;
  const unanswered = QUESTIONS.filter((q) => current[q.key] === 'X').length;
  const range = profile ? effectClassRange(profile) : null;
  const provisional = range !== null && range.min !== range.max;
  const pending = QUESTIONS.flatMap((q) => {
    const s = detection.suggestions[q.key];
    return s && current[q.key] !== s.value ? [s] : [];
  });

  const setAnswer = (key: ProfileKey, value: string) => {
    onChangeAgenticProfile(toSetting({ ...current, [key]: value } as AgenticProfile));
  };
  const applyAllSuggestions = () => {
    const next = { ...current } as Record<ProfileKey, string>;
    for (const s of pending) next[s.metric] = s.value;
    onChangeAgenticProfile(toSetting(next as unknown as AgenticProfile));
  };

  const isCompactOptIn = detection.components.length === 0 && !agenticProfile && !questionsOpen;

  if (isCompactOptIn) {
    return (
      <section
        aria-labelledby="agentic-profile-title"
        data-testid="agentic-profile-panel"
        className="rounded-lg border border-border bg-card px-3.5 py-2 flex flex-wrap items-center justify-between gap-2"
      >
        <div className="flex flex-wrap items-center gap-1.5 text-xs min-w-0">
          <h3
            id="agentic-profile-title"
            className="text-xs font-semibold text-foreground flex items-center gap-1.5"
          >
            <Bot className="h-3.5 w-3.5 text-muted-foreground shrink-0" />
            <span>Agentic AI profile</span>
          </h3>
          <span className="text-[11px] text-muted-foreground">
            · OWASP AIVSS v1.0 · Not set (no AI packages detected)
          </span>
        </div>
        <Button
          type="button"
          size="sm"
          variant="outline"
          className="h-7 px-2.5 text-[11px]"
          onClick={() => setQuestionsOpen(true)}
          aria-expanded={false}
          aria-controls="agentic-profile-questions"
        >
          <ChevronDown className="h-3.5 w-3.5" />
          <span>Configure AIVSS</span>
        </Button>
      </section>
    );
  }

  return (
    <section
      aria-labelledby="agentic-profile-title"
      data-testid="agentic-profile-panel"
      className="rounded-lg border border-border bg-card p-4 space-y-3"
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h3 id="agentic-profile-title" className="text-sm font-semibold flex items-center gap-1.5">
          <Bot className="h-4 w-4" /> Agentic AI profile
          <span className="text-[11px] font-normal text-muted-foreground">· OWASP AIVSS v1.0</span>
        </h3>
        <div className="flex flex-wrap items-center gap-1.5">
          {pending.length > 0 && (
            <Button type="button" size="sm" variant="outline" onClick={applyAllSuggestions}>
              <Sparkles className="h-3.5 w-3.5" />
              Use {pending.length} suggestion{pending.length === 1 ? '' : 's'}
            </Button>
          )}
          <Button
            type="button"
            size="sm"
            variant="outline"
            onClick={() => setQuestionsOpen((v) => !v)}
            aria-expanded={questionsOpen}
            aria-controls="agentic-profile-questions"
          >
            {questionsOpen ? <ChevronUp className="h-3.5 w-3.5" /> : <ChevronDown className="h-3.5 w-3.5" />}
            {questionsOpen ? 'Hide questions' : profile ? 'Edit answers' : 'Answer 5 questions'}
          </Button>
          {profile && (
            <Button
              type="button"
              size="sm"
              variant="ghost"
              onClick={() => onChangeAgenticProfile(null)}
              title="Remove the profile; AIVSS scores turn off for this repo"
            >
              <X className="h-3.5 w-3.5" />
              Clear
            </Button>
          )}
        </div>
      </div>

      {profile && range ? (
        <div className="space-y-1 text-xs" data-testid="agentic-profile-summary">
          <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
            {/* The range decides: a "Not sure" answer only matters when it could change the class. */}
            <span
              className={cn('font-semibold', CLASS_TONE[provisional ? 'AX' : range.max])}
              data-testid="agentic-effect-class"
            >
              {provisional
                ? `Provisional: Effect Class ${range.min}–${range.max}`
                : `Effect Class ${range.max} · ${EFFECT_CLASS_LABELS[range.max]}`}
            </span>
            <code className="font-mono text-[11px] text-muted-foreground break-all" data-testid="agentic-vector">
              {agenticProfile?.vector}
            </code>
          </div>
          <p className="text-muted-foreground">
            {explainEffectClass(profile)}
            {unanswered > 0 &&
              (provisional
                ? ` ${unanswered} of 5 answers are "Not sure", so AIVSS scores show as a range until they are answered.`
                : ` ${unanswered} of 5 answers are "Not sure", but they cannot change this class.`)}
          </p>
        </div>
      ) : (
        <p className="text-xs text-muted-foreground">
          Not set. AIVSS scores stay off for this repo until you answer at least one question. If the app does not run
          an AI model or agent, leave this unset.
        </p>
      )}

      {detection.components.length > 0 ? (
        <div className="text-xs space-y-1.5" data-testid="agentic-components">
          <p className="text-muted-foreground">
            Found {detection.components.length} AI package{detection.components.length === 1 ? '' : 's'} in this repo:
          </p>
          <ul className="flex flex-wrap gap-1.5">
            {detection.components.map((c) => (
              <li
                key={`${c.ecosystem}:${c.name}`}
                className="rounded-md border border-border bg-muted/40 px-2 py-0.5"
                title={`${c.ecosystem} · ${c.sourceFile}`}
              >
                <span className="font-mono">{c.name}</span>
                <span className="text-muted-foreground">
                  {' '}
                  · {AGENTIC_ROLE_LABELS[c.role]}
                  {c.scope === 'dev' ? ' · dev only' : ''}
                </span>
              </li>
            ))}
          </ul>
        </div>
      ) : (
        <p className="text-xs text-muted-foreground">
          No known AI agent packages found in this repo. You can still set a profile if the app runs an agent.
        </p>
      )}

      {questionsOpen && (
        <div id="agentic-profile-questions" className="space-y-3" data-testid="agentic-profile-questions">
          {QUESTIONS.map((q) => {
            const meta = AGENTIC_METRICS[q.metric];
            const suggestion = detection.suggestions[q.key];
            const selected = current[q.key];
            return (
              <fieldset key={q.key} className="rounded-md border border-border bg-muted/20 p-3 space-y-2 text-xs">
                <legend className="px-1 text-[13px] font-medium text-foreground">{q.question}</legend>
                <p className="text-[11px] text-muted-foreground">
                  {meta.name} ({q.metric}): {meta.summary}
                </p>
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-1.5">
                  {Object.entries(meta.values).map(([value, info]) => {
                    const id = `agentic-${q.key}-${value}`;
                    return (
                      <label
                        key={value}
                        htmlFor={id}
                        className={cn(
                          'flex items-start gap-2 rounded-md border px-2 py-1.5 cursor-pointer',
                          selected === value ? 'border-blue-500 bg-blue-50/60 dark:bg-blue-950/30' : 'border-border'
                        )}
                      >
                        <input
                          id={id}
                          type="radio"
                          name={`agentic-${q.key}`}
                          value={value}
                          checked={selected === value}
                          onChange={() => setAnswer(q.key, value)}
                          className="mt-0.5"
                        />
                        <span>
                          <span className="font-medium">
                            {info.label}
                            {suggestion?.value === value && (
                              <span className="ml-1.5 rounded bg-blue-100 px-1 text-[10px] font-semibold text-blue-800 dark:bg-blue-500/20 dark:text-blue-300">
                                Suggested
                              </span>
                            )}
                          </span>
                          <span className="block text-[11px] text-muted-foreground">{info.description}</span>
                        </span>
                      </label>
                    );
                  })}
                </div>
                {suggestion && (
                  <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] text-muted-foreground">
                    <span>{suggestion.reason}</span>
                    {selected !== suggestion.value && (
                      <Button
                        type="button"
                        size="sm"
                        variant="outline"
                        onClick={() => setAnswer(q.key, suggestion.value)}
                        aria-label={`Use suggestion for: ${q.question}`}
                      >
                        Use suggestion
                      </Button>
                    )}
                  </div>
                )}
              </fieldset>
            );
          })}
        </div>
      )}
    </section>
  );
}
