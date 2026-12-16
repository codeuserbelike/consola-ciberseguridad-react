import { describe, expect, it } from 'vitest';
import {
  analyzePassword,
  auditHttpHeaders,
  buildCspHeader,
  createEmptyDirective,
  DEFAULT_STRICT_CSP_CONFIG,
  encodeBase64UrlJson,
  generateSecurePassword,
  getJwtPresets,
  HTTP_HEADER_PRESETS,
  inspectJwt,
} from './securityEngine';

describe('Password Analyzer & CSPRNG Generator', () => {
  it('computes pool and Shannon entropy accurately and rates strong random passwords as excellent', () => {
    const result = analyzePassword('k9#Vm2$pLq8!xR4@zT7&');
    expect(result.length).toBe(20);
    expect(result.poolSize).toBe(94);
    expect(result.poolEntropyBits).toBeGreaterThan(120);
    expect(result.shannonEntropyBits).toBeGreaterThan(75);
    expect(result.weakPatterns).toHaveLength(0);
    expect(result.strength).toBe('excellent');
    expect(result.checklist.every((item) => item.passed)).toBe(true);
  });

  it('detects weak dictionary patterns, keyboard walks, sequences, and penalizes effective entropy', () => {
    const weak = analyzePassword('password1234');
    expect(weak.weakPatterns.length).toBeGreaterThanOrEqual(2);
    expect(weak.weakPatterns.some((p) => p.includes('password'))).toBe(true);
    expect(weak.weakPatterns.some((p) => p.includes('secuencia'))).toBe(true);
    expect(weak.effectiveEntropyBits).toBeLessThan(weak.poolEntropyBits);
    expect(['critical', 'weak']).toContain(weak.strength);

    const repeated = analyzePassword('aaaaaaaaaaaa');
    expect(repeated.shannonEntropyBits).toBe(0);
    expect(repeated.strength).toBe('critical');
  });

  it('generates cryptographically random passwords honoring length and character toggles', () => {
    const pwd = generateSecurePassword({
      length: 24,
      lowercase: true,
      uppercase: true,
      digits: true,
      symbols: true,
      excludeAmbiguous: true,
    });

    expect(pwd).toHaveLength(24);
    expect(/[a-z]/.test(pwd)).toBe(true);
    expect(/[A-Z]/.test(pwd)).toBe(true);
    expect(/[0-9]/.test(pwd)).toBe(true);
    expect(/[^a-zA-Z0-9]/.test(pwd)).toBe(true);
    expect(/[0O1lI]/.test(pwd)).toBe(false);
  });
});

describe('JWT Inspector & OWASP Auditor', () => {
  it('flags critical alg: none, missing signature, and missing exp on vulnerable JWT', () => {
    const algNoneToken = [
      encodeBase64UrlJson({ alg: 'none', typ: 'JWT' }),
      encodeBase64UrlJson({ sub: 'guest', role: 'superadmin' }),
      '',
    ].join('.');

    const result = inspectJwt(algNoneToken, 1_770_000_000_000);
    expect(result.validFormat).toBe(true);
    expect(result.algorithm).toBe('none');
    expect(result.hasSignature).toBe(false);
    expect(result.overallRisk).toBe('critical');
    expect(result.findings.some((f) => f.id === 'jwt-alg-none')).toBe(true);
    expect(result.findings.some((f) => f.id === 'jwt-missing-signature')).toBe(true);
    expect(result.findings.some((f) => f.id === 'jwt-missing-exp')).toBe(true);
  });

  it('detects expired tokens, exposed secrets, PII, and decodes UTF-8 payloads cleanly', () => {
    const expiredToken = [
      encodeBase64UrlJson({ alg: 'HS256', typ: 'JWT' }),
      encodeBase64UrlJson({
        sub: 'usr_99',
        name: 'Sofía Ñandú',
        email: 'sofia@ejemplo.es',
        password: 'SecretValue123',
        iat: 1_700_000_000,
        exp: 1_700_003_600,
      }),
      'valid_looking_signature_segment',
    ].join('.');

    const result = inspectJwt(expiredToken, 1_770_000_000_000);
    expect(result.validFormat).toBe(true);
    expect(result.payload?.name).toBe('Sofía Ñandú');
    expect(result.timestamps.exp?.isExpired).toBe(true);
    expect(result.findings.some((f) => f.id === 'jwt-expired')).toBe(true);
    expect(result.findings.some((f) => f.id === 'jwt-sensitive-secrets')).toBe(true);
    expect(result.findings.some((f) => f.id === 'jwt-pii-exposure')).toBe(true);
    expect(result.overallRisk).toBe('critical');
  });

  it('evaluates the secure preset as safe without throwing on malformed tokens', () => {
    const fixedNow = 1_770_000_000_000;
    const [securePreset] = getJwtPresets(fixedNow);
    const secureRes = inspectJwt(securePreset!.token, fixedNow);
    expect(secureRes.validFormat).toBe(true);
    expect(secureRes.overallRisk).toBe('safe');
    expect(secureRes.timestamps.exp?.isExpired).toBe(false);

    for (const malformed of ['', 'not-a-jwt', 'a.b', '!!!.@@@.sig', 'e30.invalid_json.sig']) {
      expect(() => inspectJwt(malformed, fixedNow)).not.toThrow();
      const res = inspectJwt(malformed, fixedNow);
      expect(res.validFormat).toBe(false);
      expect(res.overallRisk).toBe('invalid');
    }
  });
});

describe('HTTP Security Headers Auditor (OWASP)', () => {
  it('grades hardened banking API headers as A+ (100/100)', () => {
    const hardened = HTTP_HEADER_PRESETS[0]!.rawHeaders;
    const audit = auditHttpHeaders(hardened);

    expect(audit.score).toBe(100);
    expect(audit.grade).toBe('A+');
    expect(audit.findings.every((f) => f.status === 'pass')).toBe(true);
  });

  it('grades vulnerable server headers as F and flags Server / X-Powered-By leaks', () => {
    const vulnerable = HTTP_HEADER_PRESETS[1]!.rawHeaders;
    const audit = auditHttpHeaders(vulnerable);

    expect(audit.score).toBe(0);
    expect(audit.grade).toBe('F');
    const infoLeak = audit.findings.find((f) => f.id === 'info-leak');
    expect(infoLeak?.status).toBe('fail');
    expect(infoLeak?.value).toContain('Apache/2.4.49');
    expect(infoLeak?.value).toContain('PHP/7.4.3');
  });

  it('penalizes unsafe CSP directives and weak HSTS max-age partially', () => {
    const partial = `
      Strict-Transport-Security: max-age=3600
      Content-Security-Policy: default-src 'self'; script-src 'self' 'unsafe-inline'
      X-Content-Type-Options: nosniff
    `;
    const audit = auditHttpHeaders(partial);
    const hsts = audit.findings.find((f) => f.id === 'hsts');
    const csp = audit.findings.find((f) => f.id === 'csp');

    expect(hsts?.status).toBe('warning');
    expect(csp?.status).toBe('warning');
    expect(audit.score).toBeGreaterThan(20);
    expect(audit.score).toBeLessThan(70);
  });
});

describe('Content-Security-Policy (CSP) Builder', () => {
  it('builds a strict CSP header with zero warnings by default', () => {
    const built = buildCspHeader(DEFAULT_STRICT_CSP_CONFIG);

    expect(built.securityRating).toBe('strict');
    expect(built.warnings).toHaveLength(0);
    expect(built.headerValue).toContain("default-src 'self'");
    expect(built.headerValue).toContain("frame-ancestors 'none'");
    expect(built.headerValue).toContain('upgrade-insecure-requests');
    expect(built.fullHeader.startsWith('Content-Security-Policy: ')).toBe(true);
  });

  it('flags unsafe-inline, unsafe-eval, and wildcard directives as security warnings', () => {
    const built = buildCspHeader({
      ...DEFAULT_STRICT_CSP_CONFIG,
      scriptSrc: createEmptyDirective({
        self: true,
        unsafeInline: true,
        unsafeEval: true,
      }),
      frameAncestors: createEmptyDirective({ wildcard: true }),
    });

    expect(built.securityRating).toBe('unsafe');
    expect(built.headerValue).toContain("'unsafe-inline'");
    expect(built.headerValue).toContain("'unsafe-eval'");
    expect(built.warnings.some((w) => w.token === "'unsafe-inline'" && w.severity === 'critical')).toBe(true);
    expect(built.warnings.some((w) => w.token === "'unsafe-eval'" && w.severity === 'critical')).toBe(true);
    expect(built.warnings.some((w) => w.directive === 'frame-ancestors' && w.token === '*')).toBe(true);
  });
});
