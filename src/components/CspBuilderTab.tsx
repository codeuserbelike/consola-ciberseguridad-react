import { useMemo, useState } from 'react';
import { AlertTriangle, Code2, ShieldCheck } from 'lucide-react';
import {
  buildCspHeader,
  CSP_PRESETS,
  DEFAULT_STRICT_CSP_CONFIG,
  type CspConfig,
  type CspDirectiveSources,
} from '../utils/securityEngine';
import { CopyButton } from './CopyButton';
import { SeverityBadge } from './SeverityBadge';

type DirectiveKey =
  | 'defaultSrc'
  | 'scriptSrc'
  | 'styleSrc'
  | 'imgSrc'
  | 'frameAncestors';

interface DirectiveMeta {
  key: DirectiveKey;
  name: string;
  description: string;
  options: Array<keyof Omit<CspDirectiveSources, 'customDomains'>>;
}

const DIRECTIVE_METADATA: DirectiveMeta[] = [
  {
    key: 'defaultSrc',
    name: 'default-src',
    description: 'Política de respaldo para recursos sin directiva específica.',
    options: ['self', 'none', 'https', 'unsafeInline', 'unsafeEval', 'wildcard'],
  },
  {
    key: 'scriptSrc',
    name: 'script-src',
    description: 'Orígenes permitidos para JavaScript (defensa principal contra XSS).',
    options: ['self', 'none', 'https', 'unsafeInline', 'unsafeEval', 'data', 'wildcard'],
  },
  {
    key: 'styleSrc',
    name: 'style-src',
    description: 'Orígenes permitidos para hojas de estilo CSS.',
    options: ['self', 'none', 'https', 'unsafeInline', 'wildcard'],
  },
  {
    key: 'imgSrc',
    name: 'img-src',
    description: 'Orígenes permitidos para imágenes, iconos y SVG embebidos.',
    options: ['self', 'none', 'https', 'data', 'wildcard'],
  },
  {
    key: 'frameAncestors',
    name: 'frame-ancestors',
    description: 'Quién puede embeber esta app en un <iframe> (anti-Clickjacking).',
    options: ['none', 'self', 'https', 'wildcard'],
  },
];

const OPTION_LABELS: Record<
  keyof Omit<CspDirectiveSources, 'customDomains'>,
  { label: string; dangerous?: boolean }
> = {
  self: { label: "'self'" },
  none: { label: "'none'" },
  https: { label: 'https:' },
  data: { label: 'data:' },
  unsafeInline: { label: "'unsafe-inline'", dangerous: true },
  unsafeEval: { label: "'unsafe-eval'", dangerous: true },
  wildcard: { label: '*', dangerous: true },
};

export function CspBuilderTab() {
  const [config, setConfig] = useState<CspConfig>(DEFAULT_STRICT_CSP_CONFIG);

  const built = useMemo(() => buildCspHeader(config), [config]);

  const toggleDirectiveOption = (
    directiveKey: DirectiveKey,
    optionKey: keyof Omit<CspDirectiveSources, 'customDomains'>
  ) => {
    setConfig((prev) => {
      const current = prev[directiveKey];
      const nextVal = !current[optionKey];

      // Si se marca 'none', desactiva otras banderas; si se marca otra, apaga 'none'
      const updated: CspDirectiveSources =
        optionKey === 'none' && nextVal
          ? {
              self: false,
              none: true,
              unsafeInline: false,
              unsafeEval: false,
              wildcard: false,
              https: false,
              data: false,
              customDomains: '',
            }
          : {
              ...current,
              [optionKey]: nextVal,
              none: optionKey === 'none' ? nextVal : false,
            };

      return { ...prev, [directiveKey]: updated };
    });
  };

  const updateCustomDomains = (directiveKey: DirectiveKey, value: string) => {
    setConfig((prev) => ({
      ...prev,
      [directiveKey]: {
        ...prev[directiveKey],
        none: value.trim() ? false : prev[directiveKey].none,
        customDomains: value,
      },
    }));
  };

  return (
    <div className="space-y-6">
      {/* Cabecera y Presets */}
      <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
        <div>
          <h2 className="flex items-center gap-2 text-xl font-bold tracking-tight text-slate-900 dark:text-white">
            <Code2 className="h-5 w-5 text-emerald-500" />
            Generador de Content-Security-Policy (CSP)
          </h2>
          <p className="text-sm text-slate-600 dark:text-slate-400">
            Construye políticas CSP en vivo, audita directivas inseguras (
            <code className="rounded bg-slate-200 px-1 py-0.5 text-xs dark:bg-slate-800">
              &apos;unsafe-inline&apos;
            </code>
            ,{' '}
            <code className="rounded bg-slate-200 px-1 py-0.5 text-xs dark:bg-slate-800">
              &apos;unsafe-eval&apos;
            </code>
            ,{' '}
            <code className="rounded bg-slate-200 px-1 py-0.5 text-xs dark:bg-slate-800">
              *
            </code>
            ) y copia la cabecera HTTP o etiqueta HTML lista para producción.
          </p>
        </div>

        <div className="flex flex-wrap gap-2">
          {CSP_PRESETS.map((preset) => (
            <button
              key={preset.id}
              type="button"
              onClick={() => setConfig(preset.config)}
              className="rounded-xl border border-slate-300 bg-white px-3 py-2 text-xs font-semibold text-slate-700 hover:border-cyan-500 hover:text-cyan-700 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-200 dark:hover:border-cyan-500 dark:hover:text-cyan-300 cursor-pointer transition-colors"
            >
              {preset.label}
            </button>
          ))}
        </div>
      </div>

      {/* Salida en vivo */}
      <div className="rounded-2xl border border-slate-200 bg-white p-5 shadow-sm dark:border-slate-800 dark:bg-slate-900/75">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <span className="text-xs font-semibold tracking-wider text-slate-500 uppercase dark:text-slate-400">
              Cabecera HTTP generada
            </span>
            <SeverityBadge
              severity={
                built.securityRating === 'strict'
                  ? 'pass'
                  : built.securityRating === 'moderate'
                    ? 'medium'
                    : 'critical'
              }
              customLabel={
                built.securityRating === 'strict'
                  ? 'Política Estricta'
                  : built.securityRating === 'moderate'
                    ? 'Política Moderada'
                    : 'Directivas Inseguras'
              }
            />
          </div>
          <div className="flex flex-wrap gap-2">
            <CopyButton text={built.fullHeader} label="Copiar Header HTTP" />
            <CopyButton text={built.metaTag} label="Copiar <meta>" />
          </div>
        </div>

        <pre
          data-testid="csp-live-output"
          className="mt-3 overflow-x-auto rounded-xl border border-slate-200 bg-slate-950 p-4 font-mono text-xs leading-relaxed text-emerald-300 whitespace-pre-wrap break-all dark:border-slate-800"
        >
          {built.fullHeader}
        </pre>

        {/* Alertas de directivas inseguras */}
        {built.warnings.length > 0 ? (
          <div className="mt-4 space-y-2" role="region" aria-label="Advertencias CSP">
            {built.warnings.map((warning) => (
              <div
                key={warning.id}
                className="flex flex-wrap items-start justify-between gap-2 rounded-xl border border-rose-500/30 bg-rose-500/10 p-3 text-xs text-rose-900 dark:text-rose-200"
              >
                <div className="flex items-start gap-2">
                  <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-rose-500" />
                  <span>{warning.message}</span>
                </div>
                <SeverityBadge severity={warning.severity} />
              </div>
            ))}
          </div>
        ) : (
          <div className="mt-4 flex items-center gap-2 rounded-xl border border-emerald-500/30 bg-emerald-500/10 p-3 text-xs font-medium text-emerald-800 dark:text-emerald-300">
            <ShieldCheck className="h-4 w-4 shrink-0 text-emerald-500" />
            Sin directivas peligrosas detectadas (&apos;unsafe-inline&apos;, &apos;unsafe-eval&apos; ni comodines abiertos).
          </div>
        )}
      </div>

      {/* Controles interactivos por directiva */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        {DIRECTIVE_METADATA.map((meta) => {
          const current = config[meta.key];
          return (
            <div
              key={meta.key}
              className="rounded-2xl border border-slate-200 bg-white p-4 shadow-sm dark:border-slate-800 dark:bg-slate-900/75"
            >
              <div className="flex items-baseline justify-between gap-2">
                <h3 className="font-mono text-sm font-bold text-cyan-700 dark:text-cyan-400">
                  {meta.name}
                </h3>
                <span className="text-[11px] text-slate-500 dark:text-slate-400">
                  {meta.description}
                </span>
              </div>

              <div className="mt-3 flex flex-wrap gap-2">
                {meta.options.map((optKey) => {
                  const optMeta = OPTION_LABELS[optKey];
                  const checked = current[optKey];
                  return (
                    <label
                      key={optKey}
                      className={`inline-flex cursor-pointer items-center gap-1.5 rounded-lg border px-2.5 py-1.5 font-mono text-xs font-medium transition-colors ${
                        checked
                          ? optMeta.dangerous
                            ? 'border-rose-500/60 bg-rose-500/15 text-rose-700 dark:text-rose-300'
                            : 'border-emerald-500/60 bg-emerald-500/15 text-emerald-800 dark:text-emerald-300'
                          : 'border-slate-200 bg-slate-50 text-slate-600 hover:border-slate-300 dark:border-slate-800 dark:bg-slate-950/60 dark:text-slate-400'
                      }`}
                    >
                      <input
                        type="checkbox"
                        checked={checked}
                        onChange={() => toggleDirectiveOption(meta.key, optKey)}
                        className="h-3.5 w-3.5 accent-cyan-500"
                      />
                      <span>{optMeta.label}</span>
                    </label>
                  );
                })}
              </div>

              <div className="mt-3">
                <label
                  htmlFor={`csp-custom-${meta.key}`}
                  className="mb-1 block text-[11px] font-medium text-slate-500 dark:text-slate-400"
                >
                  Dominios adicionales (separados por espacio)
                </label>
                <input
                  id={`csp-custom-${meta.key}`}
                  type="text"
                  value={current.customDomains}
                  onChange={(e) => updateCustomDomains(meta.key, e.target.value)}
                  placeholder="https://cdn.example.com https://api.example.com"
                  spellCheck={false}
                  className="w-full rounded-lg border border-slate-300 bg-slate-50 px-3 py-1.5 font-mono text-xs text-slate-900 placeholder:text-slate-400 focus:border-cyan-500 focus:outline-none dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100"
                />
              </div>
            </div>
          );
        })}

        {/* Opciones globales de endurecimiento */}
        <div className="rounded-2xl border border-slate-200 bg-white p-4 shadow-sm dark:border-slate-800 dark:bg-slate-900/75">
          <h3 className="font-mono text-sm font-bold text-cyan-700 dark:text-cyan-400">
            Endurecimiento adicional
          </h3>
          <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
            Directivas defensivas recomendadas por OWASP ASVS y CSP Level 3.
          </p>

          <div className="mt-4 space-y-3">
            <label className="flex cursor-pointer items-start gap-3 rounded-xl border border-slate-200 bg-slate-50 p-3 dark:border-slate-800 dark:bg-slate-950/60">
              <input
                type="checkbox"
                checked={config.upgradeInsecureRequests}
                onChange={(e) =>
                  setConfig((prev) => ({
                    ...prev,
                    upgradeInsecureRequests: e.target.checked,
                  }))
                }
                className="mt-0.5 h-4 w-4 accent-emerald-500"
              />
              <div>
                <div className="font-mono text-xs font-semibold text-slate-900 dark:text-slate-100">
                  upgrade-insecure-requests
                </div>
                <div className="text-xs text-slate-500 dark:text-slate-400">
                  Indica al navegador reescribir automáticamente subrecursos HTTP a HTTPS.
                </div>
              </div>
            </label>

            <label className="flex cursor-pointer items-start gap-3 rounded-xl border border-slate-200 bg-slate-50 p-3 dark:border-slate-800 dark:bg-slate-950/60">
              <input
                type="checkbox"
                checked={config.objectSrcNone}
                onChange={(e) =>
                  setConfig((prev) => ({
                    ...prev,
                    objectSrcNone: e.target.checked,
                  }))
                }
                className="mt-0.5 h-4 w-4 accent-emerald-500"
              />
              <div>
                <div className="font-mono text-xs font-semibold text-slate-900 dark:text-slate-100">
                  object-src &apos;none&apos;
                </div>
                <div className="text-xs text-slate-500 dark:text-slate-400">
                  Bloquea plugins legados (&lt;object&gt;, &lt;embed&gt;, Flash/PDF XSS).
                </div>
              </div>
            </label>
          </div>
        </div>
      </div>
    </div>
  );
}
