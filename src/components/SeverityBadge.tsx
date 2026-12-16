import type { Severity } from '../utils/securityEngine';

const SEVERITY_CONFIG: Record<
  Severity,
  { label: string; classes: string; dot: string }
> = {
  critical: {
    label: 'Crítico',
    classes:
      'border-rose-500/40 bg-rose-500/15 text-rose-700 dark:text-rose-300',
    dot: 'bg-rose-500',
  },
  high: {
    label: 'Alto',
    classes:
      'border-orange-500/40 bg-orange-500/15 text-orange-700 dark:text-orange-300',
    dot: 'bg-orange-500',
  },
  medium: {
    label: 'Medio',
    classes:
      'border-amber-500/40 bg-amber-500/15 text-amber-800 dark:text-amber-300',
    dot: 'bg-amber-500',
  },
  low: {
    label: 'Bajo',
    classes:
      'border-cyan-500/40 bg-cyan-500/15 text-cyan-800 dark:text-cyan-300',
    dot: 'bg-cyan-500',
  },
  info: {
    label: 'Info',
    classes:
      'border-slate-400/40 bg-slate-500/10 text-slate-700 dark:text-slate-300',
    dot: 'bg-slate-400',
  },
  pass: {
    label: 'Seguro',
    classes:
      'border-emerald-500/40 bg-emerald-500/15 text-emerald-700 dark:text-emerald-300',
    dot: 'bg-emerald-500',
  },
};

interface SeverityBadgeProps {
  severity: Severity;
  customLabel?: string;
}

export function SeverityBadge({ severity, customLabel }: SeverityBadgeProps) {
  const cfg = SEVERITY_CONFIG[severity];
  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-xs font-semibold tracking-wide uppercase ${cfg.classes}`}
    >
      <span className={`h-1.5 w-1.5 rounded-full ${cfg.dot}`} aria-hidden="true" />
      {customLabel ?? cfg.label}
    </span>
  );
}
