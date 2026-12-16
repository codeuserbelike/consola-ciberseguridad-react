import { useMemo, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  GlobeLock,
  ShieldX,
} from 'lucide-react';
import {
  auditHttpHeaders,
  HTTP_HEADER_PRESETS,
  type SecurityGrade,
} from '../utils/securityEngine';
import { CopyButton } from './CopyButton';
import { SeverityBadge } from './SeverityBadge';

const GRADE_STYLES: Record<SecurityGrade, { ring: string; text: string; bg: string }> = {
  'A+': {
    ring: 'stroke-emerald-500',
    text: 'text-emerald-600 dark:text-emerald-400',
    bg: 'border-emerald-500/40 bg-emerald-500/15',
  },
  A: {
    ring: 'stroke-emerald-500',
    text: 'text-emerald-600 dark:text-emerald-400',
    bg: 'border-emerald-500/40 bg-emerald-500/15',
  },
  B: {
    ring: 'stroke-cyan-500',
    text: 'text-cyan-600 dark:text-cyan-400',
    bg: 'border-cyan-500/40 bg-cyan-500/15',
  },
  C: {
    ring: 'stroke-amber-500',
    text: 'text-amber-600 dark:text-amber-400',
    bg: 'border-amber-500/40 bg-amber-500/15',
  },
  D: {
    ring: 'stroke-orange-500',
    text: 'text-orange-600 dark:text-orange-400',
    bg: 'border-orange-500/40 bg-orange-500/15',
  },
  F: {
    ring: 'stroke-rose-500',
    text: 'text-rose-600 dark:text-rose-400',
    bg: 'border-rose-500/40 bg-rose-500/15',
  },
};

export function HttpHeadersAuditTab() {
  const [rawHeaders, setRawHeaders] = useState(
    HTTP_HEADER_PRESETS[0]?.rawHeaders ?? ''
  );

  const audit = useMemo(() => auditHttpHeaders(rawHeaders), [rawHeaders]);
  const gradeStyle = GRADE_STYLES[audit.grade];

  const passCount = audit.findings.filter((f) => f.status === 'pass').length;
  const warnCount = audit.findings.filter((f) => f.status === 'warning').length;
  const failCount = audit.findings.filter((f) => f.status === 'fail').length;

  const missingRemediationsSnippet = useMemo(() => {
    return audit.findings
      .filter((f) => f.status !== 'pass')
      .map((f) => f.remediation)
      .join('\n');
  }, [audit.findings]);

  // SVG circular gauge geometry
  const radius = 44;
  const circumference = 2 * Math.PI * radius;
  const strokeDashoffset = circumference - (audit.score / 100) * circumference;

  return (
    <div className="space-y-6">
      {/* Cabecera */}
      <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
        <div>
          <h2 className="flex items-center gap-2 text-xl font-bold tracking-tight text-slate-900 dark:text-white">
            <GlobeLock className="h-5 w-5 text-cyan-500" />
            Auditor de Headers HTTP (OWASP Secure Headers)
          </h2>
          <p className="text-sm text-slate-600 dark:text-slate-400">
            Pega cabeceras de respuesta HTTP (por ejemplo de{' '}
            <code className="rounded bg-slate-200 px-1 py-0.5 text-xs dark:bg-slate-800">
              curl -I
            </code>
            ) para obtener calificación 0–100 (A+ a F) y snippets listos de remediación.
          </p>
        </div>

        <div className="flex flex-wrap gap-2">
          {HTTP_HEADER_PRESETS.map((preset) => {
            const isSelected = rawHeaders.trim() === preset.rawHeaders.trim();
            return (
              <button
                key={preset.id}
                type="button"
                onClick={() => setRawHeaders(preset.rawHeaders)}
                className={`rounded-xl border px-3 py-2 text-xs font-semibold transition-all cursor-pointer ${
                  isSelected
                    ? 'border-cyan-500 bg-cyan-500/15 text-cyan-700 dark:text-cyan-300'
                    : 'border-slate-300 bg-white text-slate-700 hover:border-slate-400 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-200 dark:hover:border-slate-600'
                }`}
              >
                {preset.label}{' '}
                <span className="ml-1 opacity-75">({preset.badge})</span>
              </button>
            );
          })}
        </div>
      </div>

      {/* Entrada + Resumen de Calificación */}
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-3">
        <div className="lg:col-span-2 rounded-2xl border border-slate-200 bg-white p-5 shadow-sm dark:border-slate-800 dark:bg-slate-900/75">
          <div className="mb-2 flex items-center justify-between">
            <label
              htmlFor="http-headers-input"
              className="text-xs font-semibold tracking-wider text-slate-500 uppercase dark:text-slate-400"
            >
              Cabeceras HTTP de respuesta ({audit.totalParsedHeaders} detectadas)
            </label>
            <button
              type="button"
              onClick={() => setRawHeaders('')}
              className="rounded-lg border border-slate-300 px-2.5 py-1 text-xs font-medium text-slate-600 hover:bg-slate-100 dark:border-slate-700 dark:text-slate-300 dark:hover:bg-slate-800 cursor-pointer"
            >
              Limpiar
            </button>
          </div>
          <textarea
            id="http-headers-input"
            rows={10}
            value={rawHeaders}
            onChange={(e) => setRawHeaders(e.target.value)}
            placeholder={'HTTP/2 200 OK\nStrict-Transport-Security: max-age=63072000; includeSubDomains\nX-Content-Type-Options: nosniff'}
            spellCheck={false}
            className="w-full rounded-xl border border-slate-300 bg-slate-50 p-3.5 font-mono text-xs leading-relaxed text-slate-900 focus:border-cyan-500 focus:ring-2 focus:ring-cyan-500/25 focus:outline-none dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100"
          />
        </div>

        {/* Tarjeta de Score y Grado */}
        <div className="flex flex-col justify-between rounded-2xl border border-slate-200 bg-white p-5 shadow-sm dark:border-slate-800 dark:bg-slate-900/75">
          <div className="flex flex-col items-center text-center">
            <span className="text-xs font-semibold tracking-wider text-slate-500 uppercase dark:text-slate-400">
              Puntuación OWASP
            </span>

            <div className="relative mt-4 flex h-32 w-32 items-center justify-center">
              <svg className="h-32 w-32 -rotate-90" viewBox="0 0 100 100" aria-hidden="true">
                <circle
                  cx="50"
                  cy="50"
                  r={radius}
                  fill="none"
                  strokeWidth="8"
                  className="stroke-slate-200 dark:stroke-slate-800"
                />
                <circle
                  cx="50"
                  cy="50"
                  r={radius}
                  fill="none"
                  strokeWidth="8"
                  strokeLinecap="round"
                  strokeDasharray={circumference}
                  strokeDashoffset={strokeDashoffset}
                  className={`transition-all duration-500 ${gradeStyle.ring}`}
                />
              </svg>
              <div className="absolute inset-0 flex flex-col items-center justify-center">
                <span className={`font-mono text-3xl font-extrabold ${gradeStyle.text}`}>
                  {audit.grade}
                </span>
                <span className="font-mono text-xs font-semibold text-slate-500 dark:text-slate-400">
                  {audit.score} / 100
                </span>
              </div>
            </div>

            <div className="mt-4 grid w-full grid-cols-3 gap-2 text-center">
              <div className="rounded-xl border border-emerald-500/25 bg-emerald-500/10 p-2">
                <div className="font-mono text-lg font-bold text-emerald-700 dark:text-emerald-300">
                  {passCount}
                </div>
                <div className="text-[11px] text-slate-600 dark:text-slate-400">OK</div>
              </div>
              <div className="rounded-xl border border-amber-500/25 bg-amber-500/10 p-2">
                <div className="font-mono text-lg font-bold text-amber-700 dark:text-amber-300">
                  {warnCount}
                </div>
                <div className="text-[11px] text-slate-600 dark:text-slate-400">
                  Avisos
                </div>
              </div>
              <div className="rounded-xl border border-rose-500/25 bg-rose-500/10 p-2">
                <div className="font-mono text-lg font-bold text-rose-700 dark:text-rose-300">
                  {failCount}
                </div>
                <div className="text-[11px] text-slate-600 dark:text-slate-400">
                  Fallos
                </div>
              </div>
            </div>
          </div>

          <div className="mt-5 border-t border-slate-200 pt-4 dark:border-slate-800">
            {missingRemediationsSnippet ? (
              <CopyButton
                text={missingRemediationsSnippet}
                label="Copiar todas las remediaciones"
                copiedLabel="Remediaciones copiadas"
                className="w-full"
                size="md"
              />
            ) : (
              <div className="rounded-xl border border-emerald-500/30 bg-emerald-500/10 px-3 py-2 text-center text-xs font-semibold text-emerald-700 dark:text-emerald-300">
                Configuración endurecida al 100%
              </div>
            )}
          </div>
        </div>
      </div>

      {/* Lista detallada de controles */}
      <div className="space-y-3">
        {audit.findings.map((finding) => {
          const badgeSeverity =
            finding.status === 'pass'
              ? 'pass'
              : finding.status === 'warning'
                ? 'medium'
                : 'critical';

          return (
            <div
              key={finding.id}
              className="rounded-2xl border border-slate-200 bg-white p-4 shadow-sm dark:border-slate-800 dark:bg-slate-900/75"
            >
              <div className="flex flex-wrap items-start justify-between gap-3">
                <div className="flex items-start gap-3">
                  {finding.status === 'pass' ? (
                    <CheckCircle2 className="mt-0.5 h-5 w-5 shrink-0 text-emerald-500" />
                  ) : finding.status === 'warning' ? (
                    <AlertTriangle className="mt-0.5 h-5 w-5 shrink-0 text-amber-500" />
                  ) : (
                    <ShieldX className="mt-0.5 h-5 w-5 shrink-0 text-rose-500" />
                  )}
                  <div>
                    <div className="flex flex-wrap items-center gap-2">
                      <h3 className="font-mono text-sm font-bold text-slate-900 dark:text-white">
                        {finding.header}
                      </h3>
                      <SeverityBadge
                        severity={badgeSeverity}
                        customLabel={
                          finding.status === 'pass'
                            ? 'Correcto'
                            : finding.status === 'warning'
                              ? 'Mejorable'
                              : 'Crítico'
                        }
                      />
                    </div>
                    <p className="mt-1 text-xs text-slate-600 dark:text-slate-300">
                      {finding.message}
                    </p>
                  </div>
                </div>

                <span className="rounded-lg bg-slate-100 px-2.5 py-1 font-mono text-xs font-bold text-slate-700 dark:bg-slate-800 dark:text-slate-300">
                  {finding.pointsEarned}/{finding.maxPoints} pts
                </span>
              </div>

              {finding.value && (
                <div className="mt-3 rounded-lg border border-slate-200 bg-slate-50 px-3 py-2 font-mono text-xs text-slate-700 break-all dark:border-slate-800 dark:bg-slate-950/70 dark:text-slate-300">
                  <span className="font-semibold text-slate-500">Valor detectado: </span>
                  {finding.value}
                </div>
              )}

              {finding.status !== 'pass' && (
                <div className="mt-3 flex flex-col gap-2 rounded-xl border border-cyan-500/25 bg-slate-950 p-3 sm:flex-row sm:items-center sm:justify-between">
                  <pre className="overflow-x-auto font-mono text-xs text-emerald-300 whitespace-pre-wrap break-all">
                    {finding.remediation}
                  </pre>
                  <CopyButton
                    text={finding.remediation}
                    label="Copiar fix"
                    className="shrink-0"
                  />
                </div>
              )}
            </div>
          );
        })}
      </div>
    </div>
  );
}
