import { describe, expect, it } from 'vitest';
import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { App } from './App';

describe('Consola AppSec & Blue Team — App UI', () => {
  it('renders the console in dark SOC mode by default and switches between all 4 security tabs', async () => {
    const user = userEvent.setup();
    render(<App />);

    expect(screen.getByText(/Consola AppSec & Blue Team/i)).toBeInTheDocument();
    expect(document.documentElement.classList.contains('dark')).toBe(true);

    // Tab 1 activo por defecto: Analizador de Contraseñas
    expect(
      screen.getByRole('heading', { name: /Analizador de Contraseñas, Entropía y CSPRNG/i })
    ).toBeInTheDocument();

    // Cambiar a Tab 2: Inspector JWT
    await user.click(screen.getByRole('tab', { name: /Inspector JWT/i }));
    expect(
      screen.getByRole('heading', { name: /Inspector y Auditor JWT/i })
    ).toBeInTheDocument();
    expect(
      screen.getByText(/Vulnerabilidad Crítica: algoritmo "alg: none"/i)
    ).toBeInTheDocument();

    // Cambiar a Tab 3: Auditor HTTP
    await user.click(screen.getByRole('tab', { name: /Auditor HTTP/i }));
    expect(
      screen.getByRole('heading', { name: /Auditor de Headers HTTP/i })
    ).toBeInTheDocument();
    expect(screen.getByText('A+')).toBeInTheDocument();

    // Cambiar a Tab 4: Generador CSP
    await user.click(screen.getByRole('tab', { name: /Generador CSP/i }));
    expect(
      screen.getByRole('heading', { name: /Generador de Content-Security-Policy/i })
    ).toBeInTheDocument();
    expect(screen.getByTestId('csp-live-output')).toHaveTextContent(
      "Content-Security-Policy: default-src 'self'"
    );
  });

  it('toggles between dark SOC theme and light theme', async () => {
    const user = userEvent.setup();
    render(<App />);

    expect(document.documentElement.classList.contains('dark')).toBe(true);

    await user.click(screen.getByRole('button', { name: /Cambiar a tema claro/i }));
    expect(document.documentElement.classList.contains('dark')).toBe(false);

    await user.click(screen.getByRole('button', { name: /Cambiar a tema oscuro/i }));
    expect(document.documentElement.classList.contains('dark')).toBe(true);
  });

  it('updates HTTP headers score dynamically when switching to the vulnerable server preset', async () => {
    const user = userEvent.setup();
    render(<App />);

    await user.click(screen.getByRole('tab', { name: /Auditor HTTP/i }));
    expect(screen.getByText('100 / 100')).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: /Servidor Vulnerable/i }));
    expect(screen.getByText('0 / 100')).toBeInTheDocument();
    expect(screen.getByText('F')).toBeInTheDocument();
  });

  it('displays unsafe-inline warning live in CSP builder when enabling unsafe preset', async () => {
    const user = userEvent.setup();
    render(<App />);

    await user.click(screen.getByRole('tab', { name: /Generador CSP/i }));
    await user.click(screen.getByRole('button', { name: /Permisivo \(Demo Insegura\)/i }));

    expect(screen.getByTestId('csp-live-output')).toHaveTextContent("'unsafe-inline'");
    expect(screen.getByText(/debilita drásticamente la mitigación de XSS/i)).toBeInTheDocument();
  });
});
