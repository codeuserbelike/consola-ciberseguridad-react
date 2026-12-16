import { useMemo, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  Eye,
  EyeOff,
  KeyRound,
  RefreshCw,
  ShieldCheck,
  Sparkles,
  XCircle,
} from 'lucide-react';
import {
  analyzePassword,
  generateSecurePassword,
  type PasswordGeneratorOptions,
  type PasswordStrength,
} from '../utils/securityEngine';
import { CopyButton } from './CopyButton';

const STRENGTH_BAR_STYLES: Record<PasswordStrength, string> = {
  empty: 'bg-slate-400 dark:bg-slate-700',
  critical: 'bg-rose-500',
  weak: 'bg-orange-500',
  fair: 'bg-amber-400',
  strong: 'bg-cyan-500',
  excellent: 'bg-emerald-500',
};

const STRENGTH_TEXT_STYLES: Record<PasswordStrength, string> = {
  empty: 'text-slate-500 dark:text-slate-400',
  critical: 'text-rose-600 dark:text-rose-400',
  weak: 'text-orange-600 dark:text-orange-400',
  fair: 'text-amber-600 dark:text-amber-400',
  strong: 'text-cyan-600 dark:text-cyan-400',
  excellent: 'text-emerald-600 dark:text-emerald-400',
};

export function PasswordAnalyzerTab() {
  const [password, setPassword] = useState('S0c!BlueTeam#2026');
  const [showPassword, setShowPassword] = useState(true);

  const [genOptions, setGenOptions] = useState<PasswordGeneratorOptions>({
    length: 20,
    lowercase: true,
    uppercase: true,
    digits: true,
    symbols: true,
    excludeAmbiguous: false,
  });

  const [generatedPassword, setGeneratedPassword] = useState(() =>
    generateSecurePassword({
      length: 20,
      lowercase: true,
      uppercase: true,
      digits: true,
      symbols: true,
      excludeAmbiguous: false,
    })
  );

  const analysis = useMemo(() => analyzePassword(password), [password]);

  const handleRegenerate = (nextOpts: PasswordGeneratorOptions = genOptions) => {
    setGeneratedPassword(generateSecurePassword(nextOpts));
  };

  const updateGenOption = <K extends keyof PasswordGeneratorOptions>(
    key: K,
    value: PasswordGeneratorOptions[K]
  ) => {
    const next = { ...genOptions, [key]: value };
    setGenOptions(next);
    handleRegenerate(next);
  };

  return (
    <div className="space-y-6">
      {/* Cabecera de sección */}
      <div className="flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between">
        <div>
          <h2 className="text-xl font-bold tracking-tight text-slate-900 dark:text-white flex items-center gap-2">
            <KeyRound className="h-5 w-5 text-emerald-500" />
            Analizador de Contraseñas, Entropía y CSPRNG
          </h2>
          <p className="text-sm text-slate-600 dark:text-slate-400">
            Calcula entropía de pool y Shannon en tiempo real, estima cracking offline (10B intentos/s GPU) y genera claves criptográficamente seguras con{' '}
            <code className="rounded bg-slate-200 px-1 py-0.5 text-xs dark:bg-slate-800">
              crypto.getRandomValues
            </code>
            .
          </p>
        </div>
        <div className="flex flex-wrap gap-2">
          <button
            type="button"
            onClick={() => setPassword('password123')}
            className="rounded-lg border border-rose-500/30 bg-rose-500/10 px-2.5 py-1 text-xs font-medium text-rose-700 hover:bg-rose-500/20 dark:text-rose-300 cursor-pointer transition-colors"
          >
            Probar débil
          </button>
          <button
            type="button"
            onClick={() => setPassword('Tr0ub4dor&3!')}
            className="rounded-lg border border-amber-500/30 bg-amber-500/10 px-2.5 py-1 text-xs font-medium text-amber-800 hover:bg-amber-500/20 dark:text-amber-300 cursor-pointer transition-colors"
          >
            Probar media
          </button>
          <button
            type="button"
            onClick={() => setPassword(generatedPassword)}
            className="rounded-lg border border-emerald-500/30 bg-emerald-500/10 px-2.5 py-1 text-xs font-medium text-emerald-700 hover:bg-emerald-500/20 dark:text-emerald-300 cursor-pointer transition-colors"
          >
            Usar generada
          </button>
        </div>
      </div>

      {/* Entrada de contraseña y medidor principal */}
      <div className="rounded-2xl border border-slate-200 bg-white p-5 shadow-sm dark:border-slate-800 dark:bg-slate-900/75">
        <label
          htmlFor="password-analyzer-input"
          className="mb-2 block text-xs font-semibold tracking-wider text-slate-500 uppercase dark:text-slate-400"
        >
          Contraseña a evaluar (procesada únicamente en memoria local)
        </label>
        <div className="flex flex-col gap-2 sm:flex-row">
          <div className="relative flex-1">
            <input
              id="password-analyzer-input"
              type={showPassword ? 'text' : 'password'}
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              placeholder="Escribe o pega una contraseña para auditar su entropía..."
              autoComplete="off"
              spellCheck={false}
              className="w-full rounded-xl border border-slate-300 bg-slate-50 py-3 pr-12 pl-4 font-mono text-base text-slate-900 placeholder:text-slate-400 focus:border-cyan-500 focus:ring-2 focus:ring-cyan-500/25 focus:outline-none dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100"
            />
            <button
              type="button"
              onClick={() => setShowPassword((prev) => !prev)}
              className="absolute top-1/2 right-3 -translate-y-1/2 rounded-lg p-1.5 text-slate-500 hover:bg-slate-200 hover:text-slate-800 dark:text-slate-400 dark:hover:bg-slate-800 dark:hover:text-slate-200 cursor-pointer"
              aria-label={showPassword ? 'Ocultar contraseña' : 'Mostrar contraseña'}
            >
              {showPassword ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
            </button>
          </div>
          <div className="flex items-center gap-2">
            <CopyButton text={password} size="md" />
            <button
              type="button"
              onClick={() => setPassword('')}
              className="rounded-lg border border-slate-300 px-3.5 py-2 text-sm font-medium text-slate-600 hover:bg-slate-100 dark:border-slate-700 dark:text-slate-300 dark:hover:bg-slate-800 cursor-pointer"
            >
              Limpiar
            </button>
          </div>
        </div>

        {/* Barra de fortaleza */}
        <div className="mt-4">
          <div className="mb-1.5 flex items-center justify-between text-sm">
            <span className="text-slate-600 dark:text-slate-400">
              Nivel de fortaleza:{' '}
              <strong className={STRENGTH_TEXT_STYLES[analysis.strength]}>
                {analysis.strengthLabel}
              </strong>
            </span>
            <span className="font-mono text-xs text-slate-500 dark:text-slate-400">
              {analysis.length} caracteres · {analysis.strengthScore}/100
            </span>
          </div>
          <div
            className="h-2.5 w-full overflow-hidden rounded-full bg-slate-200 dark:bg-slate-800"
            role="progressbar"
            aria-valuenow={analysis.strengthScore}
            aria-valuemin={0}
            aria-valuemax={100}
            aria-label="Puntuación de fortaleza de contraseña"
          >
            <div
              className={`h-full rounded-full transition-all duration-300 ${STRENGTH_BAR_STYLES[analysis.strength]}`}
              style={{ width: `${analysis.strengthScore}%` }}
            />
          </div>
        </div>

        {/* Métricas de entropía */}
        <div className="mt-5 grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4">
          <div className="rounded-xl border border-slate-200 bg-slate-50 p-3.5 dark:border-slate-800 dark:bg-slate-950/70">
            <div className="text-xs font-medium text-slate-500 dark:text-slate-400">
              Pool de caracteres (N)
            </div>
            <div className="mt-1 font-mono text-2xl font-bold text-slate-900 dark:text-white">
              {analysis.poolSize}
            </div>
            <div className="mt-2 flex flex-wrap gap-1 text-[11px] font-mono">
              {[
                { label: 'a-z', active: analysis.charsetBreakdown.lowercase },
                { label: 'A-Z', active: analysis.charsetBreakdown.uppercase },
                { label: '0-9', active: analysis.charsetBreakdown.digits },
                { label: '!@#', active: analysis.charsetBreakdown.symbols },
              ].map((chip) => (
                <span
                  key={chip.label}
                  className={`rounded px-1.5 py-0.5 ${
                    chip.active
                      ? 'bg-emerald-500/15 text-emerald-700 dark:text-emerald-300'
                      : 'bg-slate-200 text-slate-400 dark:bg-slate-800 dark:text-slate-500'
                  }`}
                >
                  {chip.label}
                </span>
              ))}
            </div>
          </div>

          <div className="rounded-xl border border-slate-200 bg-slate-50 p-3.5 dark:border-slate-800 dark:bg-slate-950/70">
            <div className="text-xs font-medium text-slate-500 dark:text-slate-400">
              Entropía de Pool (L·log₂N)
            </div>
            <div className="mt-1 font-mono text-2xl font-bold text-cyan-600 dark:text-cyan-400">
              {analysis.poolEntropyBits}{' '}
              <span className="text-xs font-normal text-slate-500">bits</span>
            </div>
            <div className="mt-1 text-xs text-slate-500 dark:text-slate-400">
              Efectiva: <strong className="font-mono">{analysis.effectiveEntropyBits} bits</strong>
            </div>
          </div>

          <div className="rounded-xl border border-slate-200 bg-slate-50 p-3.5 dark:border-slate-800 dark:bg-slate-950/70">
            <div className="text-xs font-medium text-slate-500 dark:text-slate-400">
              Entropía de Shannon
            </div>
            <div className="mt-1 font-mono text-2xl font-bold text-violet-600 dark:text-violet-400">
              {analysis.shannonEntropyBits}{' '}
              <span className="text-xs font-normal text-slate-500">bits</span>
            </div>
            <div className="mt-1 text-xs text-slate-500 dark:text-slate-400">
              Mide diversidad real de símbolos
            </div>
          </div>

          <div className="rounded-xl border border-slate-200 bg-slate-50 p-3.5 dark:border-slate-800 dark:bg-slate-950/70">
            <div className="text-xs font-medium text-slate-500 dark:text-slate-400">
              Cracking offline (10B/s GPU)
            </div>
            <div
              className={`mt-1 text-base font-bold leading-snug ${STRENGTH_TEXT_STYLES[analysis.strength]}`}
            >
              {analysis.crackTimeDisplay}
            </div>
            <div className="mt-1 text-[11px] text-slate-500 dark:text-slate-400">
              Tiempo promedio (50% del espacio)
            </div>
          </div>
        </div>

        {/* Alertas de patrones débiles */}
        {analysis.weakPatterns.length > 0 && (
          <div
            role="alert"
            className="mt-4 rounded-xl border border-rose-500/30 bg-rose-500/10 p-4 text-sm text-rose-800 dark:text-rose-200"
          >
            <div className="flex items-center gap-2 font-semibold">
              <AlertTriangle className="h-4 w-4 text-rose-500 shrink-0" />
              Patrones predecibles detectados (penalizan la entropía efectiva):
            </div>
            <ul className="mt-2 list-disc space-y-1 pl-6 text-xs">
              {analysis.weakPatterns.map((pattern) => (
                <li key={pattern}>{pattern}</li>
              ))}
            </ul>
          </div>
        )}
      </div>

      {/* Checklist NIST/OWASP + Generador CSPRNG */}
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        {/* Checklist */}
        <div className="rounded-2xl border border-slate-200 bg-white p-5 shadow-sm dark:border-slate-800 dark:bg-slate-900/75">
          <h3 className="flex items-center gap-2 text-sm font-bold tracking-wide text-slate-900 uppercase dark:text-slate-100">
            <ShieldCheck className="h-4 w-4 text-cyan-500" />
            Checklist NIST SP 800-63B & OWASP
          </h3>
          <ul className="mt-4 space-y-3">
            {analysis.checklist.map((item) => (
              <li
                key={item.id}
                className="flex items-start gap-3 rounded-xl border border-slate-200/80 bg-slate-50 p-3 dark:border-slate-800 dark:bg-slate-950/60"
              >
                {item.passed ? (
                  <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-emerald-500" />
                ) : (
                  <XCircle className="mt-0.5 h-4 w-4 shrink-0 text-rose-500" />
                )}
                <div className="min-w-0 flex-1">
                  <div className="text-sm font-medium text-slate-800 dark:text-slate-100">
                    {item.label}
                  </div>
                  <div className="text-xs text-slate-500 dark:text-slate-400">
                    {item.detail}
                  </div>
                </div>
              </li>
            ))}
          </ul>
        </div>

        {/* Generador criptográfico CSPRNG */}
        <div className="rounded-2xl border border-slate-200 bg-white p-5 shadow-sm dark:border-slate-800 dark:bg-slate-900/75">
          <div className="flex items-center justify-between">
            <h3 className="flex items-center gap-2 text-sm font-bold tracking-wide text-slate-900 uppercase dark:text-slate-100">
              <Sparkles className="h-4 w-4 text-emerald-500" />
              Generador Seguro (CSPRNG)
            </h3>
            <span className="rounded-full bg-emerald-500/15 px-2.5 py-0.5 font-mono text-[11px] font-semibold text-emerald-700 dark:text-emerald-300">
              Web Crypto API
            </span>
          </div>

          {/* Salida generada */}
          <div className="mt-4 rounded-xl border border-slate-200 bg-slate-950 p-3.5 text-emerald-300 dark:border-slate-700">
            <div className="break-all font-mono text-base font-semibold tracking-wide select-all">
              {generatedPassword}
            </div>
            <div className="mt-3 flex flex-wrap gap-2">
              <button
                type="button"
                onClick={() => handleRegenerate()}
                className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-emerald-500 cursor-pointer transition-colors"
              >
                <RefreshCw className="h-3.5 w-3.5" />
                Regenerar
              </button>
              <CopyButton text={generatedPassword} label="Copiar clave" />
              <button
                type="button"
                onClick={() => setPassword(generatedPassword)}
                className="inline-flex items-center gap-1.5 rounded-lg border border-cyan-500/40 bg-cyan-500/15 px-3 py-1.5 text-xs font-semibold text-cyan-300 hover:bg-cyan-500/25 cursor-pointer transition-colors"
              >
                Auditar arriba
              </button>
            </div>
          </div>

          {/* Slider de longitud */}
          <div className="mt-5">
            <div className="mb-1.5 flex items-center justify-between text-sm">
              <label
                htmlFor="pwd-length-slider"
                className="font-medium text-slate-700 dark:text-slate-300"
              >
                Longitud de contraseña
              </label>
              <span className="rounded-md bg-slate-200 px-2 py-0.5 font-mono text-xs font-bold text-slate-800 dark:bg-slate-800 dark:text-cyan-300">
                {genOptions.length} caracteres
              </span>
            </div>
            <input
              id="pwd-length-slider"
              type="range"
              min={8}
              max={64}
              value={genOptions.length}
              onChange={(e) => updateGenOption('length', Number(e.target.value))}
              className="h-2 w-full cursor-pointer accent-emerald-500"
            />
            <div className="mt-1 flex justify-between font-mono text-[11px] text-slate-400">
              <span>8</span>
              <span>16</span>
              <span>32</span>
              <span>48</span>
              <span>64</span>
            </div>
          </div>

          {/* Toggles de conjuntos */}
          <div className="mt-4 grid grid-cols-1 gap-2 sm:grid-cols-2">
            {(
              [
                ['lowercase', 'Minúsculas (a-z)'],
                ['uppercase', 'Mayúsculas (A-Z)'],
                ['digits', 'Dígitos (0-9)'],
                ['symbols', 'Símbolos (!@#$%)'],
                ['excludeAmbiguous', 'Excluir ambiguos (0O1lI)'],
              ] as const
            ).map(([key, label]) => (
              <label
                key={key}
                className="flex cursor-pointer items-center gap-2.5 rounded-xl border border-slate-200 bg-slate-50 px-3 py-2 text-xs font-medium text-slate-700 hover:border-cyan-500/40 dark:border-slate-800 dark:bg-slate-950/60 dark:text-slate-200"
              >
                <input
                  type="checkbox"
                  checked={Boolean(genOptions[key])}
                  onChange={(e) => updateGenOption(key, e.target.checked)}
                  className="h-4 w-4 rounded border-slate-400 accent-emerald-500"
                />
                <span>{label}</span>
              </label>
            ))}
          </div>
        </div>
      </div>
    </div>
  );
}
