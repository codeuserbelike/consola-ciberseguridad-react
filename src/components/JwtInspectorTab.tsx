import { useMemo, useState } from 'react';
import {
  AlertOctagon,
  Clock,
  FileKey2,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import { getJwtPresets, inspectJwt } from '../utils/securityEngine';
import { CopyButton } from './CopyButton';
import { SeverityBadge } from './SeverityBadge';

export function JwtInspectorTab() {
  const presets = useMemo(() => getJwtPresets(), []);
  const [tokenInput, setTokenInput] = useState(presets[1]?.token ?? '');

  const result = useMemo(() => inspectJwt(tokenInput), [tokenInput]);

  return (
    <div className="space-y-6">
      {/* Cabecera */}
      <div className="flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between">
        <div>
          <h2 className="flex items-center gap-2 text-xl font-bold tracking-tight text-slate-900 dark:text-white">
            <FileKey2 className="h-5 w-5 text-cyan-500" />
            Inspector y Auditor JWT (OWASP)
          </h2>
          <p className="text-sm text-slate-600 dark:text-slate-400">
            Decodifica Base64URL UTF-8 localmente e identifica riesgos clásicos:{' '}
            <code className="rounded bg-slate-200 px-1 py-0.5 text-xs dark:bg-slate-800">
              alg: none
            </code>
            , firma ausente, tokens expirados, secretos o PII expuestos en el payload.
          </p>
        </div>
      </div>

      {/* Presets educativos */}
      <div className="grid grid-cols-1 gap-3 md:grid-cols-3">
        {presets.map((preset) => {
          const isActive = tokenInput.trim() === preset.token;
          const badgeStyle =
            preset.id === 'secure-hs256'
              ? 'bg-emerald-500/15 text-emerald-700 dark:text-emerald-300'
              : preset.id === 'vuln-alg-none'
                ? 'bg-rose-500/15 text-rose-700 dark:text-rose-300'
                : 'bg-amber-500/15 text-amber-800 dark:text-amber-300';

          return (
            <button
              key={preset.id}
              type="button"
              onClick={() => setTokenInput(preset.token)}
              className={`rounded-xl border p-3.5 text-left transition-all cursor-pointer ${
                isActive
                  ? 'border-cyan-500 bg-cyan-500/10 shadow-sm'
                  : 'border-slate-200 bg-white hover:border-slate-300 dark:border-slate-800 dark:bg-slate-900/70 dark:hover:border-slate-700'
              }`}
            >
              <div className="flex items-center justify-between gap-2">
                <span className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                  {preset.label}
                </span>
                <span
                  className={`rounded-full px-2 py-0.5 text-[11px] font-semibold ${badgeStyle}`}
                >
                  {preset.badge}
                </span>
              </div>
              <p className="mt-1 text-xs text-slate-600 dark:text-slate-400">
                {preset.description}
              </p>
            </button>
          );
        })}
      </div>

      {/* Textarea de JWT */}
      <div className="rounded-2xl border border-slate-200 bg-white p-5 shadow-sm dark:border-slate-800 dark:bg-slate-900/75">
        <div className="mb-2 flex items-center justify-between">
          <label
            htmlFor="jwt-input-area"
            className="text-xs font-semibold tracking-wider text-slate-500 uppercase dark:text-slate-400"
          >
            Token JWT codificado (Header · Payload · Signature)
          </label>
          <div className="flex items-center gap-2">
            <CopyButton text={tokenInput} label="Copiar JWT" />
            <button
              type="button"
              onClick={() => setTokenInput('')}
              className="rounded-lg border border-slate-300 px-2.5 py-1.5 text-xs font-medium text-slate-600 hover:bg-slate-100 dark:border-slate-700 dark:text-slate-300 dark:hover:bg-slate-800 cursor-pointer"
            >
              Limpiar
            </button>
          </div>
        </div>

        <textarea
          id="jwt-input-area"
          rows={4}
          value={tokenInput}
          onChange={(e) => setTokenInput(e.target.value)}
          placeholder="eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signature"
          spellCheck={false}
          className="w-full rounded-xl border border-slate-300 bg-slate-50 p-3.5 font-mono text-xs leading-relaxed text-slate-900 focus:border-cyan-500 focus:ring-2 focus:ring-cyan-500/25 focus:outline-none dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100"
        />

        {/* Vista segmentada por colores */}
        {result.validFormat && (
          <div className="mt-3 rounded-xl border border-slate-200 bg-slate-50 p-3 font-mono text-xs break-all dark:border-slate-800 dark:bg-slate-950/80">
            <span className="text-cyan-600 dark:text-cyan-400" title="Header">
              {result.rawParts.header}
            </span>
            <span className="text-slate-400">.</span>
            <span className="text-violet-600 dark:text-violet-400" title="Payload">
              {result.rawParts.payload}
            </span>
            <span className="text-slate-400">.</span>
            <span className="text-amber-600 dark:text-amber-400" title="Signature">
              {result.rawParts.signature || '(vacía)'}
            </span>
          </div>
        )}

        {/* Error de formato */}
        {!result.validFormat && result.error && (
          <div
            role="alert"
            className="mt-3 flex items-start gap-2.5 rounded-xl border border-rose-500/40 bg-rose-500/10 p-3.5 text-sm text-rose-800 dark:text-rose-200"
          >
            <AlertOctagon className="mt-0.5 h-4 w-4 shrink-0 text-rose-500" />
            <span>{result.error}</span>
          </div>
        )}
      </div>

      {/* Resultados decodificados + Timestamps */}
      {result.validFormat && result.header && result.payload && (
        <>
          <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
            {/* Header JSON */}
            <div className="rounded-2xl border border-slate-200 bg-white p-5 shadow-sm dark:border-slate-800 dark:bg-slate-900/75">
              <div className="mb-3 flex items-center justify-between">
                <h3 className="text-sm font-bold tracking-wide text-cyan-700 uppercase dark:text-cyan-400">
                  Header (JOSE)
                </h3>
                <CopyButton
                  text={JSON.stringify(result.header, null, 2)}
                  label="Copiar JSON"
                />
              </div>
              <pre className="overflow-x-auto rounded-xl border border-slate-200 bg-slate-950 p-4 font-mono text-xs text-cyan-300 dark:border-slate-800">
                {JSON.stringify(result.header, null, 2)}
              </pre>
              <div className="mt-3 flex flex-wrap gap-2 text-xs">
                <span className="rounded-lg bg-slate-100 px-2.5 py-1 font-mono text-slate-700 dark:bg-slate-800 dark:text-slate-300">
                  alg: <strong>{result.algorithm ?? 'ausente'}</strong>
                </span>
                <span
                  className={`rounded-lg px-2.5 py-1 font-mono ${
                    result.hasSignature
                      ? 'bg-emerald-500/15 text-emerald-700 dark:text-emerald-300'
                      : 'bg-rose-500/15 text-rose-700 dark:text-rose-300'
                  }`}
                >
                  firma: <strong>{result.hasSignature ? 'presente' : 'AUSENTE'}</strong>
                </span>
              </div>
            </div>

            {/* Payload JSON */}
            <div className="rounded-2xl border border-slate-200 bg-white p-5 shadow-sm dark:border-slate-800 dark:bg-slate-900/75">
              <div className="mb-3 flex items-center justify-between">
                <h3 className="text-sm font-bold tracking-wide text-violet-700 uppercase dark:text-violet-400">
                  Payload (Claims)
                </h3>
                <CopyButton
                  text={JSON.stringify(result.payload, null, 2)}
                  label="Copiar JSON"
                />
              </div>
              <pre className="overflow-x-auto rounded-xl border border-slate-200 bg-slate-950 p-4 font-mono text-xs text-violet-300 dark:border-slate-800">
                {JSON.stringify(result.payload, null, 2)}
              </pre>
            </div>
          </div>

          {/* Timestamps destacados */}
          {(result.timestamps.iat || result.timestamps.exp || result.timestamps.nbf) && (
            <div className="rounded-2xl border border-slate-200 bg-white p-5 shadow-sm dark:border-slate-800 dark:bg-slate-900/75">
              <h3 className="mb-3 flex items-center gap-2 text-sm font-bold tracking-wide text-slate-900 uppercase dark:text-slate-100">
                <Clock className="h-4 w-4 text-amber-500" />
                Línea de Tiempo de Claims Temporales
              </h3>
              <div className="grid grid-cols-1 gap-3 md:grid-cols-3">
                {result.timestamps.iat && (
                  <div className="rounded-xl border border-slate-200 bg-slate-50 p-3.5 dark:border-slate-800 dark:bg-slate-950/60">
                    <div className="text-xs font-semibold text-slate-500 uppercase dark:text-slate-400">
                      Emitido (iat)
                    </div>
                    <div className="mt-1 font-mono text-xs text-slate-900 dark:text-slate-100">
                      {result.timestamps.iat.iso}
                    </div>
                    <div className="mt-1 text-xs text-slate-500">
                      {result.timestamps.iat.relative} · epoch {result.timestamps.iat.raw}
                    </div>
                  </div>
                )}

                {result.timestamps.exp && (
                  <div
                    className={`rounded-xl border p-3.5 ${
                      result.timestamps.exp.isExpired
                        ? 'border-rose-500/40 bg-rose-500/10'
                        : 'border-emerald-500/40 bg-emerald-500/10'
                    }`}
                  >
                    <div className="flex items-center justify-between">
                      <span className="text-xs font-semibold uppercase text-slate-700 dark:text-slate-200">
                        Expiración (exp)
                      </span>
                      <span
                        className={`rounded-full px-2 py-0.5 text-[10px] font-bold uppercase ${
                          result.timestamps.exp.isExpired
                            ? 'bg-rose-500 text-white'
                            : 'bg-emerald-500 text-slate-950'
                        }`}
                      >
                        {result.timestamps.exp.isExpired ? 'Expirado' : 'Vigente'}
                      </span>
                    </div>
                    <div className="mt-1 font-mono text-xs text-slate-900 dark:text-slate-100">
                      {result.timestamps.exp.iso}
                    </div>
                    <div className="mt-1 text-xs text-slate-600 dark:text-slate-300">
                      {result.timestamps.exp.relative} · epoch {result.timestamps.exp.raw}
                    </div>
                  </div>
                )}

                {result.timestamps.nbf && (
                  <div className="rounded-xl border border-slate-200 bg-slate-50 p-3.5 dark:border-slate-800 dark:bg-slate-950/60">
                    <div className="text-xs font-semibold text-slate-500 uppercase dark:text-slate-400">
                      No válido antes de (nbf)
                    </div>
                    <div className="mt-1 font-mono text-xs text-slate-900 dark:text-slate-100">
                      {result.timestamps.nbf.iso}
                    </div>
                    <div className="mt-1 text-xs text-slate-500">
                      {result.timestamps.nbf.relative}
                    </div>
                  </div>
                )}
              </div>
            </div>
          )}

          {/* Hallazgos de seguridad */}
          <div className="rounded-2xl border border-slate-200 bg-white p-5 shadow-sm dark:border-slate-800 dark:bg-slate-900/75">
            <div className="mb-4 flex items-center justify-between">
              <h3 className="flex items-center gap-2 text-sm font-bold tracking-wide text-slate-900 uppercase dark:text-slate-100">
                {result.overallRisk === 'safe' ? (
                  <ShieldCheck className="h-4 w-4 text-emerald-500" />
                ) : (
                  <ShieldAlert className="h-4 w-4 text-rose-500" />
                )}
                Hallazgos de Auditoría OWASP ({result.findings.length})
              </h3>
            </div>

            <div className="space-y-3">
              {result.findings.map((finding) => (
                <div
                  key={finding.id}
                  className="rounded-xl border border-slate-200 bg-slate-50 p-4 dark:border-slate-800 dark:bg-slate-950/60"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <h4 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                      {finding.title}
                    </h4>
                    <SeverityBadge severity={finding.severity} />
                  </div>
                  <p className="mt-1.5 text-xs leading-relaxed text-slate-600 dark:text-slate-300">
                    {finding.description}
                  </p>
                  <div className="mt-2.5 rounded-lg border border-slate-200/80 bg-white px-3 py-2 text-xs text-slate-700 dark:border-slate-800 dark:bg-slate-900 dark:text-slate-300">
                    <span className="font-semibold text-cyan-700 dark:text-cyan-400">
                      Remediación:{' '}
                    </span>
                    {finding.recommendation}
                  </div>
                </div>
              ))}
            </div>
          </div>
        </>
      )}
    </div>
  );
}
