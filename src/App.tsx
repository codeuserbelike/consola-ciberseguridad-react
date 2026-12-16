import { useEffect, useState } from 'react';
import {
  Code2,
  FileKey2,
  GlobeLock,
  KeyRound,
  Lock,
  Moon,
  Shield,
  Sun,
} from 'lucide-react';
import { PasswordAnalyzerTab } from './components/PasswordAnalyzerTab';
import { JwtInspectorTab } from './components/JwtInspectorTab';
import { HttpHeadersAuditTab } from './components/HttpHeadersAuditTab';
import { CspBuilderTab } from './components/CspBuilderTab';

type TabId = 'passwords' | 'jwt' | 'headers' | 'csp';

interface TabDefinition {
  id: TabId;
  label: string;
  shortDesc: string;
  icon: typeof KeyRound;
}

const TABS: TabDefinition[] = [
  {
    id: 'passwords',
    label: 'Entropía y Contraseñas',
    shortDesc: 'Shannon · Pool · CSPRNG',
    icon: KeyRound,
  },
  {
    id: 'jwt',
    label: 'Inspector JWT',
    shortDesc: 'Base64URL · alg:none · OWASP',
    icon: FileKey2,
  },
  {
    id: 'headers',
    label: 'Auditor HTTP',
    shortDesc: 'Score A+–F · HSTS · CSP',
    icon: GlobeLock,
  },
  {
    id: 'csp',
    label: 'Generador CSP',
    shortDesc: 'Directivas · Anti-XSS',
    icon: Code2,
  },
];

export function App() {
  const [activeTab, setActiveTab] = useState<TabId>('passwords');
  const [isDark, setIsDark] = useState<boolean>(true);

  useEffect(() => {
    const root = document.documentElement;
    if (isDark) {
      root.classList.add('dark');
    } else {
      root.classList.remove('dark');
    }
  }, [isDark]);

  return (
    <div className="soc-grid-bg min-h-screen bg-slate-50 text-slate-900 transition-colors duration-200 dark:bg-slate-950 dark:text-slate-100">
      {/* Barra superior estilo consola SOC */}
      <header className="sticky top-0 z-20 border-b border-slate-200/90 bg-white/85 backdrop-blur-md dark:border-slate-800/90 dark:bg-slate-950/85">
        <div className="mx-auto flex max-w-6xl items-center justify-between gap-4 px-4 py-3.5 sm:px-6">
          <div className="flex items-center gap-3">
            <div className="flex h-10 w-10 items-center justify-center rounded-xl border border-emerald-500/30 bg-emerald-500/15 text-emerald-600 shadow-sm dark:text-emerald-400">
              <Shield className="h-5 w-5" />
            </div>
            <div>
              <div className="flex flex-wrap items-center gap-2">
                <h1 className="text-base font-extrabold tracking-tight text-slate-900 sm:text-lg dark:text-white">
                  Consola AppSec &amp; Blue Team
                </h1>
                <span className="inline-flex items-center gap-1.5 rounded-full border border-emerald-500/35 bg-emerald-500/10 px-2.5 py-0.5 text-[11px] font-semibold text-emerald-700 dark:text-emerald-300">
                  <span
                    className="h-1.5 w-1.5 rounded-full bg-emerald-500 animate-pulse"
                    aria-hidden="true"
                  />
                  100% Local · Offline
                </span>
              </div>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                Suite educativa defensiva en React + TypeScript · Cero llamadas de red
              </p>
            </div>
          </div>

          <button
            type="button"
            onClick={() => setIsDark((prev) => !prev)}
            className="inline-flex items-center gap-2 rounded-xl border border-slate-300 bg-white px-3 py-2 text-xs font-semibold text-slate-700 shadow-xs hover:border-cyan-500/60 hover:text-cyan-700 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-200 dark:hover:border-cyan-500/60 dark:hover:text-cyan-300 cursor-pointer transition-colors"
            aria-label={isDark ? 'Cambiar a tema claro' : 'Cambiar a tema oscuro'}
          >
            {isDark ? <Sun className="h-4 w-4 text-amber-400" /> : <Moon className="h-4 w-4 text-slate-700" />}
            <span className="hidden sm:inline">{isDark ? 'Modo Claro' : 'Modo SOC Oscuro'}</span>
          </button>
        </div>

        {/* Navegación por pestañas */}
        <div className="mx-auto max-w-6xl px-4 pb-3 sm:px-6">
          <nav
            role="tablist"
            aria-label="Herramientas de auditoría de seguridad"
            className="grid grid-cols-2 gap-2 lg:grid-cols-4"
          >
            {TABS.map((tab) => {
              const Icon = tab.icon;
              const isSelected = activeTab === tab.id;
              return (
                <button
                  key={tab.id}
                  id={`tab-${tab.id}`}
                  role="tab"
                  type="button"
                  aria-selected={isSelected}
                  aria-controls={`panel-${tab.id}`}
                  onClick={() => setActiveTab(tab.id)}
                  className={`flex items-center gap-3 rounded-xl border px-3.5 py-2.5 text-left transition-all cursor-pointer ${
                    isSelected
                      ? 'border-cyan-500/70 bg-cyan-500/12 text-slate-900 shadow-sm dark:border-cyan-500/60 dark:bg-cyan-500/15 dark:text-white'
                      : 'border-slate-200 bg-slate-50/70 text-slate-600 hover:border-slate-300 hover:bg-white dark:border-slate-800 dark:bg-slate-900/60 dark:text-slate-400 dark:hover:border-slate-700 dark:hover:text-slate-200'
                  }`}
                >
                  <Icon
                    className={`h-4 w-4 shrink-0 ${
                      isSelected
                        ? 'text-cyan-600 dark:text-cyan-400'
                        : 'text-slate-400 dark:text-slate-500'
                    }`}
                  />
                  <div className="min-w-0">
                    <div className="truncate text-xs font-bold sm:text-sm">
                      {tab.label}
                    </div>
                    <div className="hidden truncate font-mono text-[10px] text-slate-500 sm:block dark:text-slate-400">
                      {tab.shortDesc}
                    </div>
                  </div>
                </button>
              );
            })}
          </nav>
        </div>
      </header>

      {/* Panel activo */}
      <main className="mx-auto max-w-6xl px-4 py-6 sm:px-6 sm:py-8">
        <div
          id={`panel-${activeTab}`}
          role="tabpanel"
          aria-labelledby={`tab-${activeTab}`}
        >
          {activeTab === 'passwords' && <PasswordAnalyzerTab />}
          {activeTab === 'jwt' && <JwtInspectorTab />}
          {activeTab === 'headers' && <HttpHeadersAuditTab />}
          {activeTab === 'csp' && <CspBuilderTab />}
        </div>
      </main>

      {/* Pie de página educativo y de privacidad */}
      <footer className="mt-8 border-t border-slate-200 bg-white/70 py-5 dark:border-slate-800 dark:bg-slate-950/70">
        <div className="mx-auto flex max-w-6xl flex-col items-center justify-between gap-2 px-4 text-center text-xs text-slate-500 sm:flex-row sm:px-6 sm:text-left dark:text-slate-400">
          <div className="flex items-center gap-2">
            <Lock className="h-3.5 w-3.5 text-emerald-500 shrink-0" />
            <span>
              Privacidad garantizada: todos los análisis se ejecutan 100% en tu navegador sin enviar datos a ningún servidor.
            </span>
          </div>
          <div className="font-mono text-[11px]">
            Orlando Mo Chen · 2026 · Licencia MIT
          </div>
        </div>
      </footer>
    </div>
  );
}

export default App;
