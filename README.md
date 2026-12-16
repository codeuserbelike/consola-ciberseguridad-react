# Consola AppSec & Blue Team (React + TypeScript)

[![CI](https://github.com/codeuserbelike/consola-ciberseguridad-react/actions/workflows/ci.yml/badge.svg)](https://github.com/codeuserbelike/consola-ciberseguridad-react/actions/workflows/ci.yml)
[![Live Demo](https://img.shields.io/badge/Live%20Demo-GitHub%20Pages-10b981?style=flat&logo=github)](https://codeuserbelike.github.io/consola-ciberseguridad-react/)
[![TypeScript](https://img.shields.io/badge/TypeScript-5%20Strict-3178c6?style=flat&logo=typescript&logoColor=white)](https://www.typescriptlang.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-0ea5e9.svg)](./LICENSE)

Suite interactiva de ciberseguridad defensiva (**Blue Team / AppSec**) desarrollada en **React 18 + TypeScript 5 (`strict: true`) + Tailwind CSS v4**, diseñada para auditar contraseñas, tokens JWT, cabeceras HTTP OWASP y políticas Content-Security-Policy (CSP) en tiempo real.

> **Demo en vivo:** https://codeuserbelike.github.io/consola-ciberseguridad-react/

---

## Privacidad y Ejecución 100% Local

Esta herramienta está construida con un enfoque estricto de **privacidad por diseño**:

- **100% client-side y offline:** toda la lógica de cálculo de entropía, decodificación Base64URL, evaluación de headers HTTP y generación criptográfica se ejecuta únicamente en la memoria del navegador.
- **Cero llamadas a APIs externas:** ninguna contraseña, token JWT ni cabecera HTTP abandona jamás tu dispositivo.
- **Uso educativo defensivo:** incluye presets controlados para aprender a detectar y remediar vulnerabilidades reales de OWASP.

---

## Herramientas Incluidas

1. **Analizador de Contraseñas, Entropía y Generador CSPRNG**
   - Cálculo simultáneo de tamaño de pool ($N$), **entropía de pool** ($L \cdot \log_2 N$), **entropía de Shannon** y entropía efectiva penalizada.
   - Estimación de tiempo promedio de cracking offline frente a un rig GPU de $10^{10}$ intentos/segundo.
   - Detección de patrones débiles (diccionario común, *keyboard walks*, secuencias alfanuméricas, repeticiones y años) y checklist **NIST SP 800-63B / OWASP**.
   - Generador criptográfico basado en `crypto.getRandomValues()` con *rejection sampling* (sin sesgo de módulo), control de longitud (8–64), filtros de clases y copia en 1 clic.

2. **Inspector y Auditor JWT (OWASP)**
   - Decodificación segura Base64URL UTF-8 de Header y Payload (resiliente frente a tokens malformados).
   - 3 presets educativos: *Token Seguro HS256*, *Vulnerable `alg: none`* y *Expirado + PII en payload*.
   - Línea de tiempo visual de claims temporales (`iat`, `nbf`, `exp`) con estado vigente/expirado.
   - Auditoría automática de `alg: none`, ausencia de firma, expiración, TTL excesivo, credenciales/PII en claro y escalada de privilegios por claims de rol.

3. **Auditor de Headers HTTP (OWASP Secure Headers)**
   - Parser de respuestas HTTP crudas (salida de `curl -I`) con 2 presets: *API Bancaria Hardened* (`A+`) vs *Servidor Vulnerable* (`F`).
   - Calificación ponderada **0–100 (`A+` a `F`)** evaluando `Strict-Transport-Security`, `Content-Security-Policy`, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `Permissions-Policy` y fugas de *fingerprinting* (`Server`, `X-Powered-By`, `X-AspNet-Version`).
   - Snippets copiables individuales y exportación conjunta de remediaciones faltantes.

4. **Generador de Content-Security-Policy (CSP)**
   - Constructor interactivo por directiva (`default-src`, `script-src`, `style-src`, `img-src`, `frame-ancestors`, `object-src 'none'`, `upgrade-insecure-requests`).
   - Salida en vivo de cabecera HTTP y etiqueta HTML `<meta>` con copia en 1 clic.
   - Detección inmediata de configuraciones riesgosas (`'unsafe-inline'`, `'unsafe-eval'`, `*`, `data:` en scripts y orígenes `http://`).

---

## Arquitectura

```mermaid
flowchart TD
    UI["App.tsx (Tema SOC Oscuro/Claro + 4 Pestañas)"]
    UI --> T1["PasswordAnalyzerTab.tsx"]
    UI --> T2["JwtInspectorTab.tsx"]
    UI --> T3["HttpHeadersAuditTab.tsx"]
    UI --> T4["CspBuilderTab.tsx"]

    T1 --> ENG["src/utils/securityEngine.ts (Motor Puro TypeScript)"]
    T2 --> ENG
    T3 --> ENG
    T4 --> ENG

    ENG --> WEBCRYPTO["Web Crypto API (crypto.getRandomValues)"]
    ENG --> DECODER["TextDecoder UTF-8 + Parser Base64URL"]
    ENG --> RULES["Reglas OWASP / NIST SP 800-63B / CSP"]

    SHARED["Componentes Compartidos (SeverityBadge, CopyButton)"] --> T1
    SHARED --> T2
    SHARED --> T3
    SHARED --> T4
```

---

## Stack Tecnológico

- **React 18** + **TypeScript 5** (`strict: true`, `noUncheckedIndexedAccess: true`)
- **Vite 6** (configurado con `base: '/consola-ciberseguridad-react/'` para GitHub Pages)
- **Tailwind CSS v4** (`@tailwindcss/vite`) con soporte de modo SOC oscuro por defecto y modo claro
- **Lucide React** para iconografía técnica ligera
- **Vitest** + **React Testing Library** + **jsdom** para pruebas unitarias y de interfaz
- **GitHub Actions** para CI (`ci.yml`) y despliegue continuo en GitHub Pages (`deploy.yml`)

---

## Cómo Ejecutar Localmente

Requisitos: **Node.js 20+** (recomendado Node 22 LTS).

```bash
# 1. Instalar dependencias
npm install

# 2. Servidor de desarrollo
npm run dev

# 3. Verificación estática de tipos TypeScript
npx tsc --noEmit

# 4. Ejecutar suite de pruebas (Vitest + Testing Library)
npm test

# 5. Compilar bundle de producción
npm run build
```

---

## Estructura del Proyecto

```text
consola-ciberseguridad-react/
├── .github/workflows/
│   ├── ci.yml                     # Verificación automática: tsc, test y build
│   └── deploy.yml                 # Despliegue automático a GitHub Pages
├── src/
│   ├── components/
│   │   ├── CopyButton.tsx         # Botón de copiado en 1 clic con feedback visual
│   │   ├── CspBuilderTab.tsx      # Constructor interactivo CSP
│   │   ├── HttpHeadersAuditTab.tsx# Auditor de headers HTTP con medidor SVG
│   │   ├── JwtInspectorTab.tsx    # Decodificador y auditor JWT
│   │   ├── PasswordAnalyzerTab.tsx# Analizador de entropía + generador CSPRNG
│   │   └── SeverityBadge.tsx      # Etiquetas de severidad SOC
│   ├── test/
│   │   └── setup.ts               # Configuración jest-dom para Vitest
│   ├── utils/
│   │   ├── securityEngine.ts      # Motor AppSec puro (sin efectos secundarios de red)
│   │   └── securityEngine.test.ts # Pruebas unitarias del motor de seguridad
│   ├── App.tsx                    # Shell de consola SOC, navegación y tema
│   ├── App.test.tsx               # Pruebas de integración de UI y pestañas
│   ├── index.css                  # Tailwind CSS v4 + tema oscuro personalizado
│   └── main.tsx                   # Punto de entrada React
├── GUIA_APRENDIZAJE.md            # Fundamentos teóricos y 8 preguntas de entrevista
├── LICENSE                        # Licencia MIT (2026 Orlando Mo Chen)
├── index.html
├── package.json
├── tsconfig.json
└── vite.config.ts
```

---

## Guía de Estudio

Consulta [GUIA_APRENDIZAJE.md](./GUIA_APRENDIZAJE.md) para profundizar en las fórmulas matemáticas de entropía, el funcionamiento interno de JWT (`alg: none`, confusión de algoritmos), headers OWASP, CSP y 8 preguntas frecuentes de entrevistas de AppSec / Blue Team.
