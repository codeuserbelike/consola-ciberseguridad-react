// Pure TypeScript Blue Team / AppSec Security Engine (100% client-side, zero network calls)

export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info' | 'pass';

// ============================================================================
// 1. ANALIZADOR DE CONTRASEÑAS, ENTROPÍA Y GENERADOR CSPRNG
// ============================================================================

export interface PasswordCheckItem {
  id: string;
  label: string;
  passed: boolean;
  detail: string;
}

export type PasswordStrength =
  | 'empty'
  | 'critical'
  | 'weak'
  | 'fair'
  | 'strong'
  | 'excellent';

export interface PasswordAnalysis {
  password: string;
  length: number;
  poolSize: number;
  poolEntropyBits: number;
  shannonEntropyBits: number;
  effectiveEntropyBits: number;
  charsetBreakdown: {
    lowercase: boolean;
    uppercase: boolean;
    digits: boolean;
    symbols: boolean;
  };
  strength: PasswordStrength;
  strengthLabel: string;
  strengthScore: number;
  estimatedCrackSeconds: number;
  crackTimeDisplay: string;
  weakPatterns: string[];
  checklist: PasswordCheckItem[];
}

export interface PasswordGeneratorOptions {
  length: number;
  lowercase: boolean;
  uppercase: boolean;
  digits: boolean;
  symbols: boolean;
  excludeAmbiguous?: boolean;
}

const COMMON_WEAK_WORDS = [
  'password',
  'contraseña',
  'contrasena',
  'admin',
  'administrator',
  'root',
  'toor',
  'qwerty',
  'qwertyuiop',
  'asdfgh',
  'zxcvbn',
  '123456',
  '12345678',
  '123456789',
  'letmein',
  'welcome',
  'iloveyou',
  'abc123',
  'passw0rd',
  'p@ssw0rd',
  'secret',
  'dragon',
  'master',
  'monkey',
  'football',
  'baseball',
  'superman',
  'trustno1',
  'shadow',
  'sunshine',
  'princess',
  'charlie',
  'donald',
  'access',
  'login',
  'test',
  'guest',
];

const KEYBOARD_WALKS = [
  'qwerty',
  'qwertz',
  'azerty',
  'asdfgh',
  'zxcvbn',
  '1qaz2wsx',
  'qazwsx',
  'poiuyt',
  'lkjhgf',
  'mnbvcx',
];

const GPU_GUESSES_PER_SECOND = 1e10; // 10B guesses/sec (rig GPU offline contra hash rápido)

function hasAlphanumericSequence(input: string, minRun = 4): boolean {
  if (input.length < minRun) return false;
  const lower = input.toLowerCase();
  let asc = 1;
  let desc = 1;

  for (let i = 1; i < lower.length; i++) {
    const prev = lower.charCodeAt(i - 1);
    const curr = lower.charCodeAt(i);
    const prevIsAlphaNum =
      (prev >= 48 && prev <= 57) || (prev >= 97 && prev <= 122);
    const currIsAlphaNum =
      (curr >= 48 && curr <= 57) || (curr >= 97 && curr <= 122);

    if (prevIsAlphaNum && currIsAlphaNum && curr === prev + 1) {
      asc += 1;
      desc = 1;
    } else if (prevIsAlphaNum && currIsAlphaNum && curr === prev - 1) {
      desc += 1;
      asc = 1;
    } else {
      asc = 1;
      desc = 1;
    }

    if (asc >= minRun || desc >= minRun) {
      return true;
    }
  }
  return false;
}

export function formatCrackTime(seconds: number): string {
  if (!Number.isFinite(seconds) || seconds < 1) {
    return 'Instantáneo (< 1 s)';
  }
  if (seconds < 60) {
    const val = Math.round(seconds);
    return `${val} ${val === 1 ? 'segundo' : 'segundos'}`;
  }
  const minutes = seconds / 60;
  if (minutes < 60) {
    const val = Math.round(minutes);
    return `${val} ${val === 1 ? 'minuto' : 'minutos'}`;
  }
  const hours = minutes / 60;
  if (hours < 24) {
    const val = Math.round(hours);
    return `${val} ${val === 1 ? 'hora' : 'horas'}`;
  }
  const days = hours / 24;
  if (days < 30) {
    const val = Math.round(days);
    return `${val} ${val === 1 ? 'día' : 'días'}`;
  }
  const months = days / 30.4375;
  if (months < 12) {
    const val = Math.round(months);
    return `${val} ${val === 1 ? 'mes' : 'meses'}`;
  }
  const years = days / 365.25;
  if (years < 100) {
    const val = Math.round(years);
    return `${val} ${val === 1 ? 'año' : 'años'}`;
  }
  if (years < 1e6) {
    const centuries = Math.round(years / 100);
    return `${centuries.toLocaleString('es-ES')} siglos`;
  }
  if (years < 1e9) {
    const millions = Math.round(years / 1e6);
    return `${millions.toLocaleString('es-ES')} millones de años`;
  }
  return 'Miles de millones de años (> edad del universo)';
}

export function analyzePassword(password: string): PasswordAnalysis {
  const length = password.length;

  const hasLower = /[a-z]/.test(password);
  const hasUpper = /[A-Z]/.test(password);
  const hasDigits = /[0-9]/.test(password);
  const hasAsciiSymbols = /[^a-zA-Z0-9\s]/.test(password);
  const hasSpace = /\s/.test(password);
  const hasNonAscii = /[^\x20-\x7E]/.test(password);

  let poolSize = 0;
  if (hasLower) poolSize += 26;
  if (hasUpper) poolSize += 26;
  if (hasDigits) poolSize += 10;
  if (hasAsciiSymbols || hasSpace) poolSize += 32;
  if (hasNonAscii) poolSize += 32;

  const poolEntropyBits =
    length > 0 && poolSize > 0
      ? Number((length * Math.log2(poolSize)).toFixed(1))
      : 0;

  // Entropía de Shannon empírica: L * (-sum(p_i * log2(p_i)))
  let shannonPerChar = 0;
  const freqMap = new Map<string, number>();
  for (const ch of password) {
    freqMap.set(ch, (freqMap.get(ch) ?? 0) + 1);
  }
  if (length > 0) {
    for (const count of freqMap.values()) {
      const p = count / length;
      shannonPerChar -= p * Math.log2(p);
    }
  }
  const shannonEntropyBits = Number((length * shannonPerChar).toFixed(1));

  // Detección de patrones débiles y secuencias
  const weakPatterns: string[] = [];
  const lower = password.toLowerCase();

  if (length > 0) {
    const matchedCommon = COMMON_WEAK_WORDS.find((w) => lower.includes(w));
    if (matchedCommon) {
      weakPatterns.push(
        `Contiene palabra o contraseña filtrada común ("${matchedCommon}")`
      );
    }

    const matchedWalk = KEYBOARD_WALKS.find((walk) => lower.includes(walk));
    if (matchedWalk && matchedWalk !== matchedCommon) {
      weakPatterns.push(`Contiene patrón de teclado ("${matchedWalk}")`);
    }

    if (hasAlphanumericSequence(password, 4)) {
      weakPatterns.push(
        'Contiene secuencia alfanumérica predecible (ej. 1234, abcd, 9876)'
      );
    }

    if (/(.)\1\1/.test(password)) {
      weakPatterns.push(
        'Contiene 3 o más caracteres idénticos consecutivos (ej. aaa, 111)'
      );
    }

    if (/(?:19[6-9]\d|20[0-2]\d)/.test(password)) {
      weakPatterns.push(
        'Contiene un año de calendario (frecuente en ataques con reglas)'
      );
    }
  }

  // Entropía efectiva penalizada por repetición y patrones predecibles
  let effectiveEntropyBits = 0;
  if (length > 0) {
    const uniqueRatio = freqMap.size / length;
    const diversityFactor =
      freqMap.size === 1
        ? 0.08
        : Math.min(1, Math.pow(uniqueRatio, 0.75) * 1.12);

    let adjusted = poolEntropyBits * diversityFactor;
    if (shannonEntropyBits === 0) {
      adjusted = Math.min(adjusted, 4);
    }

    // Penalizaciones acumulativas por patrones débiles
    let penaltyBits = 0;
    if (weakPatterns.some((p) => p.includes('palabra o contraseña filtrada'))) {
      penaltyBits += 28;
    }
    if (weakPatterns.some((p) => p.includes('patrón de teclado'))) {
      penaltyBits += 18;
    }
    if (weakPatterns.some((p) => p.includes('secuencia alfanumérica'))) {
      penaltyBits += 16;
    }
    if (weakPatterns.some((p) => p.includes('caracteres idénticos'))) {
      penaltyBits += 14;
    }
    if (weakPatterns.some((p) => p.includes('año de calendario'))) {
      penaltyBits += 8;
    }

    effectiveEntropyBits = Number(Math.max(0, adjusted - penaltyBits).toFixed(1));
  }

  const estimatedCrackSeconds =
    effectiveEntropyBits > 0
      ? (0.5 * Math.pow(2, effectiveEntropyBits)) / GPU_GUESSES_PER_SECOND
      : 0;

  const crackTimeDisplay =
    length === 0 ? '—' : formatCrackTime(estimatedCrackSeconds);

  let strength: PasswordStrength = 'empty';
  let strengthLabel = 'Sin entrada';
  let strengthScore = 0;

  if (length > 0) {
    if (effectiveEntropyBits < 28) {
      strength = 'critical';
      strengthLabel = 'Crítica';
      strengthScore = Math.max(8, Math.round((effectiveEntropyBits / 28) * 20));
    } else if (effectiveEntropyBits < 45) {
      strength = 'weak';
      strengthLabel = 'Débil';
      strengthScore = 20 + Math.round(((effectiveEntropyBits - 28) / 17) * 20);
    } else if (effectiveEntropyBits < 65) {
      strength = 'fair';
      strengthLabel = 'Moderada';
      strengthScore = 40 + Math.round(((effectiveEntropyBits - 45) / 20) * 22);
    } else if (effectiveEntropyBits < 85) {
      strength = 'strong';
      strengthLabel = 'Fuerte';
      strengthScore = 62 + Math.round(((effectiveEntropyBits - 65) / 20) * 22);
    } else {
      strength = 'excellent';
      strengthLabel = 'Excelente';
      strengthScore = Math.min(
        100,
        84 + Math.round(((effectiveEntropyBits - 85) / 35) * 16)
      );
    }
  }

  const activeClasses = [
    hasLower,
    hasUpper,
    hasDigits,
    hasAsciiSymbols || hasNonAscii,
  ].filter(Boolean).length;

  const checklist: PasswordCheckItem[] = [
    {
      id: 'min-length-12',
      label: 'Longitud mínima NIST / OWASP (>= 12 caracteres)',
      passed: length >= 12,
      detail:
        length >= 12
          ? `Cumple (${length} caracteres)`
          : `Faltan ${12 - length} caracteres para el mínimo recomendado`,
    },
    {
      id: 'strong-length-16',
      label: 'Longitud recomendada para cuentas críticas (>= 16 caracteres)',
      passed: length >= 16,
      detail:
        length >= 16
          ? `Cumple (${length} caracteres)`
          : `Actual: ${length} caracteres (ideal: 16+)`,
    },
    {
      id: 'charset-diversity',
      label: 'Diversidad de conjunto (>= 3 clases de caracteres)',
      passed: activeClasses >= 3,
      detail: `${activeClasses}/4 clases activas (pool = ${poolSize} símbolos)`,
    },
    {
      id: 'no-weak-patterns',
      label: 'Libre de patrones predecibles, secuencias o diccionario',
      passed: length > 0 && weakPatterns.length === 0,
      detail:
        length === 0
          ? 'Introduce una contraseña para evaluar'
          : weakPatterns.length === 0
            ? 'No se detectaron patrones débiles conocidos'
            : `${weakPatterns.length} patrón(es) riesgoso(s) detectado(s)`,
    },
    {
      id: 'entropy-threshold',
      label: 'Entropía efectiva >= 60 bits contra cracking offline',
      passed: effectiveEntropyBits >= 60,
      detail: `${effectiveEntropyBits} bits efectivos`,
    },
  ];

  return {
    password,
    length,
    poolSize,
    poolEntropyBits,
    shannonEntropyBits,
    effectiveEntropyBits,
    charsetBreakdown: {
      lowercase: hasLower,
      uppercase: hasUpper,
      digits: hasDigits,
      symbols: hasAsciiSymbols || hasNonAscii,
    },
    strength,
    strengthLabel,
    strengthScore,
    estimatedCrackSeconds,
    crackTimeDisplay,
    weakPatterns,
    checklist,
  };
}

function getCryptoRandomInt(maxExclusive: number): number {
  if (maxExclusive <= 1) return 0;
  const maxUint32 = 0x100000000;
  const limit = Math.floor(maxUint32 / maxExclusive) * maxExclusive;
  const buffer = new Uint32Array(1);

  let randomValue = 0;
  do {
    crypto.getRandomValues(buffer);
    randomValue = buffer[0] ?? 0;
  } while (randomValue >= limit);

  return randomValue % maxExclusive;
}

export function generateSecurePassword(options: PasswordGeneratorOptions): string {
  const length = Math.max(8, Math.min(64, Math.floor(options.length)));

  const filterAmbiguous = (chars: string): string =>
    options.excludeAmbiguous ? chars.replace(/[0O1lI|`'"]/g, '') : chars;

  const sets: string[] = [];
  if (options.lowercase) sets.push(filterAmbiguous('abcdefghijklmnopqrstuvwxyz'));
  if (options.uppercase) sets.push(filterAmbiguous('ABCDEFGHIJKLMNOPQRSTUVWXYZ'));
  if (options.digits) sets.push(filterAmbiguous('0123456789'));
  if (options.symbols) sets.push(filterAmbiguous('!@#$%^&*()-_=+[]{};:,.<>?'));

  // Respaldo seguro si el usuario desactiva todas las opciones
  if (sets.length === 0) {
    sets.push('abcdefghijkmnopqrstuvwxyz', '23456789');
  }

  const combinedPool = sets.join('');
  const result: string[] = [];

  // Garantiza al menos un carácter de cada clase seleccionada
  for (const charset of sets) {
    if (result.length < length && charset.length > 0) {
      const idx = getCryptoRandomInt(charset.length);
      result.push(charset[idx] ?? charset[0] ?? 'a');
    }
  }

  // Completa el resto de la longitud con el pool combinado
  while (result.length < length) {
    const idx = getCryptoRandomInt(combinedPool.length);
    result.push(combinedPool[idx] ?? 'a');
  }

  // Mezcla criptográfica Fisher-Yates usando crypto.getRandomValues
  for (let i = result.length - 1; i > 0; i--) {
    const j = getCryptoRandomInt(i + 1);
    const temp = result[i]!;
    result[i] = result[j]!;
    result[j] = temp;
  }

  return result.join('');
}

// ============================================================================
// 2. INSPECTOR Y AUDITOR JWT (OWASP)
// ============================================================================

export interface JwtFinding {
  id: string;
  title: string;
  description: string;
  severity: Severity;
  recommendation: string;
}

export interface JwtTimestampInfo {
  raw: number;
  iso: string;
  relative: string;
}

export interface JwtInspectionResult {
  validFormat: boolean;
  error: string | null;
  rawParts: {
    header: string;
    payload: string;
    signature: string;
  };
  header: Record<string, unknown> | null;
  payload: Record<string, unknown> | null;
  algorithm: string | null;
  hasSignature: boolean;
  timestamps: {
    iat?: JwtTimestampInfo;
    exp?: JwtTimestampInfo & { isExpired: boolean };
    nbf?: JwtTimestampInfo & { isNotYetValid: boolean };
  };
  findings: JwtFinding[];
  overallRisk: 'safe' | 'warning' | 'critical' | 'invalid';
}

export interface JwtPreset {
  id: string;
  label: string;
  badge: string;
  description: string;
  token: string;
}

export function encodeBase64UrlJson(data: Record<string, unknown>): string {
  const json = JSON.stringify(data);
  const bytes = new TextEncoder().encode(json);
  let binary = '';
  for (const byte of bytes) {
    binary += String.fromCharCode(byte);
  }
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

export function decodeBase64UrlUtf8(segment: string): string | null {
  if (!segment || !/^[A-Za-z0-9_-]+$/.test(segment)) {
    return null;
  }
  const base64 = segment.replace(/-/g, '+').replace(/_/g, '/');
  const paddingNeeded = (4 - (base64.length % 4)) % 4;
  if (paddingNeeded === 3) {
    return null;
  }
  const padded = base64 + '='.repeat(paddingNeeded);

  try {
    const binary = atob(padded);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) {
      bytes[i] = binary.charCodeAt(i);
    }
    return new TextDecoder('utf-8', { fatal: true }).decode(bytes);
  } catch {
    return null;
  }
}

function parseJsonObject(raw: string): Record<string, unknown> | null {
  try {
    const parsed: unknown = JSON.parse(raw);
    if (parsed !== null && typeof parsed === 'object' && !Array.isArray(parsed)) {
      return parsed as Record<string, unknown>;
    }
    return null;
  } catch {
    return null;
  }
}

function formatRelativeSeconds(diffSeconds: number): string {
  const abs = Math.abs(Math.round(diffSeconds));
  const prefix = diffSeconds < 0 ? 'hace ' : 'en ';

  if (abs < 60) return `${prefix}${abs} s`;
  if (abs < 3600) return `${prefix}${Math.round(abs / 60)} min`;
  if (abs < 86400) return `${prefix}${Math.round(abs / 3600)} h`;
  const days = Math.round(abs / 86400);
  return `${prefix}${days} ${days === 1 ? 'día' : 'días'}`;
}

const SECRET_KEY_PATTERNS = [
  'password',
  'passwd',
  'pwd',
  'secret',
  'api_key',
  'apikey',
  'private_key',
  'credit_card',
  'card_number',
  'cvv',
  'pin',
  'ssn',
  'dni',
  'passport',
];

const PII_KEY_PATTERNS = [
  'email',
  'correo',
  'phone',
  'telefono',
  'mobile',
  'address',
  'direccion',
  'dob',
  'birth_date',
  'birthdate',
];

const PRIVILEGE_KEY_PATTERNS = [
  'role',
  'roles',
  'admin',
  'is_admin',
  'isadmin',
  'permissions',
  'perms',
  'privilege',
];

function collectMatchingKeys(
  obj: Record<string, unknown>,
  patterns: string[],
  prefix = ''
): string[] {
  const matches: string[] = [];
  for (const [key, value] of Object.entries(obj)) {
    const fullPath = prefix ? `${prefix}.${key}` : key;
    const normalized = key.toLowerCase();
    if (patterns.some((pattern) => normalized === pattern || normalized.includes(pattern))) {
      matches.push(fullPath);
    }
    if (value !== null && typeof value === 'object' && !Array.isArray(value)) {
      matches.push(
        ...collectMatchingKeys(value as Record<string, unknown>, patterns, fullPath)
      );
    }
  }
  return matches;
}

export function inspectJwt(
  rawInput: string,
  nowMs: number = Date.now()
): JwtInspectionResult {
  const cleaned = rawInput.trim().replace(/^Bearer\s+/i, '');

  if (!cleaned) {
    return {
      validFormat: false,
      error: 'Introduce un token JWT en formato header.payload.signature para auditar.',
      rawParts: { header: '', payload: '', signature: '' },
      header: null,
      payload: null,
      algorithm: null,
      hasSignature: false,
      timestamps: {},
      findings: [],
      overallRisk: 'invalid',
    };
  }

  const parts = cleaned.split('.');
  if (parts.length !== 3) {
    return {
      validFormat: false,
      error: `Formato JWT inválido: se esperaban exactamente 3 segmentos separados por punto (encontrados: ${parts.length}).`,
      rawParts: {
        header: parts[0] ?? '',
        payload: parts[1] ?? '',
        signature: parts[2] ?? '',
      },
      header: null,
      payload: null,
      algorithm: null,
      hasSignature: false,
      timestamps: {},
      findings: [
        {
          id: 'jwt-malformed-segments',
          title: 'Estructura JWS/JWT malformada',
          description:
            'Un JWT compacto estándar debe constar exactamente de tres segmentos Base64URL: Header.Payload.Signature.',
          severity: 'high',
          recommendation:
            'Verifica que el token no esté truncado ni incluya espacios o caracteres extraños.',
        },
      ],
      overallRisk: 'invalid',
    };
  }

  const [rawHeader = '', rawPayload = '', rawSignature = ''] = parts;
  const decodedHeaderStr = decodeBase64UrlUtf8(rawHeader);
  const decodedPayloadStr = decodeBase64UrlUtf8(rawPayload);

  if (!decodedHeaderStr || !decodedPayloadStr) {
    return {
      validFormat: false,
      error:
        'Error al decodificar Base64URL/UTF-8 en el Header o Payload. El token contiene caracteres inválidos.',
      rawParts: {
        header: rawHeader,
        payload: rawPayload,
        signature: rawSignature,
      },
      header: null,
      payload: null,
      algorithm: null,
      hasSignature: rawSignature.length > 0,
      timestamps: {},
      findings: [
        {
          id: 'jwt-invalid-b64',
          title: 'Codificación Base64URL corrupta',
          description:
            'No fue posible decodificar el Header o Payload como Base64URL UTF-8 válido.',
          severity: 'high',
          recommendation:
            'Asegúrate de usar alfabeto Base64URL (- y _ sin padding obligatorio) y JSON válido en UTF-8.',
        },
      ],
      overallRisk: 'invalid',
    };
  }

  const header = parseJsonObject(decodedHeaderStr);
  const payload = parseJsonObject(decodedPayloadStr);

  if (!header || !payload) {
    return {
      validFormat: false,
      error: 'El Header o Payload decodificado no es un objeto JSON válido.',
      rawParts: {
        header: rawHeader,
        payload: rawPayload,
        signature: rawSignature,
      },
      header,
      payload,
      algorithm: null,
      hasSignature: rawSignature.length > 0,
      timestamps: {},
      findings: [
        {
          id: 'jwt-invalid-json',
          title: 'Contenido JSON inválido en Header o Payload',
          description:
            'Los segmentos Base64URL deben representar objetos JSON (clave-valor) válidos.',
          severity: 'high',
          recommendation: 'Inspecciona el emisor del token y rechaza tokens malformados en el servidor.',
        },
      ],
      overallRisk: 'invalid',
    };
  }

  const findings: JwtFinding[] = [];
  const algorithm = typeof header.alg === 'string' ? header.alg : null;
  const hasSignature = rawSignature.trim().length > 0;
  const nowSec = Math.floor(nowMs / 1000);

  // 1. Revisión de algoritmo (alg: none / ausente / simétrico)
  if (!algorithm) {
    findings.push({
      id: 'jwt-missing-alg',
      title: 'Claim "alg" ausente en el Header',
      description:
        'El encabezado no declara un algoritmo de firma explícito, lo cual puede provocar comportamientos inseguros en librerías mal configuradas.',
      severity: 'high',
      recommendation:
        'Configura una lista blanca estricta de algoritmos en el verificador del servidor (ej. ["RS256"] o ["EdDSA"]).',
    });
  } else if (algorithm.toLowerCase() === 'none') {
    findings.push({
      id: 'jwt-alg-none',
      title: 'Vulnerabilidad Crítica: algoritmo "alg: none"',
      description:
        'El token declara alg: "none", un vector clásico de bypass de autenticación que permite falsificar claims arbitrarios sin conocer la clave secreta.',
      severity: 'critical',
      recommendation:
        'Rechaza incondicionalmente alg: "none" en el backend y fija el algoritmo esperado en la llamada de verificación (nunca confíes en header.alg).',
    });
  } else if (/^HS(256|384|512)$/i.test(algorithm)) {
    findings.push({
      id: 'jwt-hmac-info',
      title: `Algoritmo simétrico ${algorithm} detectado`,
      description:
        'HMAC requiere que emisor y verificador compartan el mismo secreto. Si el secreto es débil, es vulnerable a cracking offline; además, debe protegerse contra ataques de confusión RS256 -> HS256.',
      severity: 'info',
      recommendation:
        'Utiliza un secreto aleatorio >= 256 bits o migra a firmas asimétricas (RS256 / ES256 / EdDSA) cuando existan múltiples servicios verificadores.',
    });
  }

  // 2. Revisión de presencia de firma
  if (!hasSignature) {
    findings.push({
      id: 'jwt-missing-signature',
      title: 'Firma criptográfica ausente',
      description:
        'El tercer segmento (Signature) está vacío. Cualquier atacante puede modificar el payload sin invalidar el token.',
      severity: 'critical',
      recommendation:
        'Verifica siempre la firma criptográfica con librerías actualizadas antes de confiar en ningún claim.',
    });
  }

  // 3. Timestamps: iat, exp, nbf
  const timestamps: JwtInspectionResult['timestamps'] = {};

  if (typeof payload.iat === 'number' && Number.isFinite(payload.iat)) {
    timestamps.iat = {
      raw: payload.iat,
      iso: new Date(payload.iat * 1000).toISOString(),
      relative: formatRelativeSeconds(payload.iat - nowSec),
    };
  }

  if (typeof payload.nbf === 'number' && Number.isFinite(payload.nbf)) {
    const isNotYetValid = payload.nbf > nowSec;
    timestamps.nbf = {
      raw: payload.nbf,
      iso: new Date(payload.nbf * 1000).toISOString(),
      relative: formatRelativeSeconds(payload.nbf - nowSec),
      isNotYetValid,
    };
    if (isNotYetValid) {
      findings.push({
        id: 'jwt-nbf-future',
        title: 'Token aún no válido (claim "nbf" en el futuro)',
        description: `El claim nbf indica que el token no debe aceptarse antes de ${timestamps.nbf.iso}.`,
        severity: 'low',
        recommendation:
          'Asegura la sincronización NTP entre servidores y respeta el claim nbf al validar.',
      });
    }
  }

  if (typeof payload.exp === 'number' && Number.isFinite(payload.exp)) {
    const isExpired = payload.exp < nowSec;
    timestamps.exp = {
      raw: payload.exp,
      iso: new Date(payload.exp * 1000).toISOString(),
      relative: formatRelativeSeconds(payload.exp - nowSec),
      isExpired,
    };

    if (isExpired) {
      findings.push({
        id: 'jwt-expired',
        title: 'Token expirado (claim "exp" vencido)',
        description: `El token caducó ${timestamps.exp.relative} (${timestamps.exp.iso}).`,
        severity: 'high',
        recommendation:
          'Rechaza el token en el servidor y solicita renovación mediante un Refresh Token rotatorio seguro.',
      });
    } else {
      const ttlSeconds =
        timestamps.iat !== undefined
          ? payload.exp - timestamps.iat.raw
          : payload.exp - nowSec;
      if (ttlSeconds > 86400 * 30) {
        findings.push({
          id: 'jwt-long-ttl',
          title: 'Tiempo de vida (TTL) excesivo (> 30 días)',
          description:
            'Un Access Token de larga duración amplía drásticamente la ventana de explotación en caso de robo (XSS, logs o dispositivo comprometido).',
          severity: 'medium',
          recommendation:
            'Limita los Access Tokens a 5–60 minutos y usa Refresh Tokens revocables en cookies HttpOnly + Secure + SameSite.',
        });
      }
    }
  } else {
    findings.push({
      id: 'jwt-missing-exp',
      title: 'Ausencia de claim de expiración ("exp")',
      description:
        'Sin el claim "exp", el token puede permanecer válido indefinidamente si se filtra.',
      severity: 'high',
      recommendation:
        'Incluye siempre un claim "exp" corto (ej. 15 minutos) y exige su presencia en el middleware de autenticación.',
    });
  }

  // 4. Datos sensibles, secretos y PII en payload (recordar: Base64URL NO es cifrado)
  const secretKeys = collectMatchingKeys(payload, SECRET_KEY_PATTERNS);
  if (secretKeys.length > 0) {
    findings.push({
      id: 'jwt-sensitive-secrets',
      title: `Credenciales o secretos expuestos en payload (${secretKeys.join(', ')})`,
      description:
        'El payload de un JWS solo está codificado en Base64URL, NO cifrado. Cualquiera que intercepte el token puede leer estos campos en texto claro.',
      severity: 'critical',
      recommendation:
        'Nunca incluyas contraseñas, claves API, DNI ni secretos en un JWT. Usa identificadores opacos (sub) o JWE si el cifrado es estrictamente necesario.',
    });
  }

  const piiKeys = collectMatchingKeys(payload, PII_KEY_PATTERNS);
  if (piiKeys.length > 0) {
    findings.push({
      id: 'jwt-pii-exposure',
      title: `Datos personales (PII) en payload sin cifrar (${piiKeys.join(', ')})`,
      description:
        'Incluir PII dentro de tokens puede exponer información sensible en navegadores, proxies, cachés o registros de diagnóstico.',
      severity: 'medium',
      recommendation:
        'Aplica minimización de datos (GDPR/OWASP): guarda solo el identificador de sujeto ("sub") en el token y consulta el perfil en el backend.',
    });
  }

  // 5. Claims de privilegios / roles
  const privKeys = collectMatchingKeys(payload, PRIVILEGE_KEY_PATTERNS);
  if (privKeys.length > 0) {
    const escalatedRisk =
      !hasSignature || (algorithm !== null && algorithm.toLowerCase() === 'none');
    findings.push({
      id: 'jwt-privilege-claims',
      title: `Claims de autorización/privilegios presentes (${privKeys.join(', ')})`,
      description: escalatedRisk
        ? 'Combinado con una firma ausente o alg: none, un atacante puede escalar a superadmin modificando directamente este claim.'
        : 'Los claims de rol dentro del JWT pueden quedar desactualizados si se revocan permisos antes de que venza el token.',
      severity: escalatedRisk ? 'high' : 'low',
      recommendation:
        'Usa TTL cortos, valida la firma estrictamente y revalida permisos críticos (pagos, admin) contra la base de datos o lista de revocación.',
    });
  }

  // 6. Recomendación general si no hay hallazgos críticos/altos/medios
  const hasSevere = findings.some(
    (f) => f.severity === 'critical' || f.severity === 'high' || f.severity === 'medium'
  );

  if (!hasSevere) {
    findings.unshift({
      id: 'jwt-baseline-ok',
      title: 'Estructura y claims base correctos (auditoría estática)',
      description:
        'El token cuenta con algoritmo definido, firma presente, expiración vigente y no expone secretos ni PII evidentes. Recuerda que la validez criptográfica real solo puede verificarse en el servidor con la clave privada/pública.',
      severity: 'pass',
      recommendation:
        'Mantén la verificación estricta de firma, issuer ("iss"), audience ("aud") y algoritmo esperado en tu backend.',
    });
  }

  let overallRisk: JwtInspectionResult['overallRisk'] = 'safe';
  if (findings.some((f) => f.severity === 'critical')) {
    overallRisk = 'critical';
  } else if (findings.some((f) => f.severity === 'high' || f.severity === 'medium')) {
    overallRisk = 'warning';
  }

  return {
    validFormat: true,
    error: null,
    rawParts: {
      header: rawHeader,
      payload: rawPayload,
      signature: rawSignature,
    },
    header,
    payload,
    algorithm,
    hasSignature,
    timestamps,
    findings,
    overallRisk,
  };
}

export function getJwtPresets(nowMs: number = Date.now()): JwtPreset[] {
  const nowSec = Math.floor(nowMs / 1000);

  const secureToken = [
    encodeBase64UrlJson({ alg: 'HS256', typ: 'JWT', kid: 'key-2026-01' }),
    encodeBase64UrlJson({
      sub: 'usr_49281',
      iss: 'https://auth.bancoseguro.example',
      aud: 'api-pagos-v2',
      iat: nowSec - 300,
      exp: nowSec + 3300,
      jti: '9f84c1b2-2a4c-4e1a-b882-0d5f8129a31c',
    }),
    'SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c',
  ].join('.');

  const algNoneToken = [
    encodeBase64UrlJson({ alg: 'none', typ: 'JWT' }),
    encodeBase64UrlJson({
      sub: 'usr_guest_01',
      role: 'superadmin',
      is_admin: true,
      permissions: ['users:delete', 'vault:export'],
    }),
    '',
  ].join('.');

  const expiredPiiToken = [
    encodeBase64UrlJson({ alg: 'HS256', typ: 'JWT' }),
    encodeBase64UrlJson({
      sub: 'usr_8821',
      name: 'Sofía Martínez',
      email: 'sofia.martinez@empresa.example',
      dni: '44920182X',
      password: 'Verano2024!',
      role: 'admin',
      iat: 1704067200,
      exp: 1704070800,
    }),
    'dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk',
  ].join('.');

  return [
    {
      id: 'secure-hs256',
      label: 'Token Seguro HS256',
      badge: 'Seguro',
      description: 'TTL corto (1 h), firma presente y claims mínimos sin PII.',
      token: secureToken,
    },
    {
      id: 'vuln-alg-none',
      label: 'Vulnerable alg: none',
      badge: 'Crítico',
      description: 'Sin firma, alg: none, sin expiración y escalada a superadmin.',
      token: algNoneToken,
    },
    {
      id: 'expired-pii',
      label: 'Expirado + PII en payload',
      badge: 'Alto Riesgo',
      description: 'Token caducado con contraseña, DNI y correo en texto claro Base64URL.',
      token: expiredPiiToken,
    },
  ];
}

// ============================================================================
// 3. AUDITOR DE HEADERS HTTP (OWASP SECURE HEADERS)
// ============================================================================

export type SecurityGrade = 'A+' | 'A' | 'B' | 'C' | 'D' | 'F';

export interface HeaderAuditFinding {
  id: string;
  header: string;
  category: 'security' | 'info-leak';
  present: boolean;
  value: string | null;
  status: 'pass' | 'warning' | 'fail';
  pointsEarned: number;
  maxPoints: number;
  message: string;
  remediation: string;
}

export interface HttpHeadersAuditResult {
  totalParsedHeaders: number;
  parsedHeaders: Record<string, string>;
  score: number;
  grade: SecurityGrade;
  findings: HeaderAuditFinding[];
}

export interface HttpHeaderPreset {
  id: string;
  label: string;
  badge: string;
  rawHeaders: string;
}

export const HTTP_HEADER_PRESETS: HttpHeaderPreset[] = [
  {
    id: 'hardened-bank-api',
    label: 'API Bancaria Hardened',
    badge: 'Grado A+',
    rawHeaders: `HTTP/2 200 OK
Content-Type: application/json; charset=utf-8
Strict-Transport-Security: max-age=63072000; includeSubDomains; preload
Content-Security-Policy: default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; frame-ancestors 'none'; base-uri 'none'; upgrade-insecure-requests
X-Content-Type-Options: nosniff
X-Frame-Options: DENY
Referrer-Policy: strict-origin-when-cross-origin
Permissions-Policy: geolocation=(), camera=(), microphone=(), payment=(), usb=()
Cache-Control: no-store`,
  },
  {
    id: 'vulnerable-server',
    label: 'Servidor Vulnerable',
    badge: 'Grado F',
    rawHeaders: `HTTP/1.1 200 OK
Date: Wed, 16 Dec 2026 10:15:00 GMT
Content-Type: text/html; charset=UTF-8
Server: Apache/2.4.49 (Ubuntu)
X-Powered-By: PHP/7.4.3
X-AspNet-Version: 4.0.30319
Connection: keep-alive`,
  },
];

function computeGrade(score: number): SecurityGrade {
  if (score >= 95) return 'A+';
  if (score >= 85) return 'A';
  if (score >= 70) return 'B';
  if (score >= 55) return 'C';
  if (score >= 40) return 'D';
  return 'F';
}

export function auditHttpHeaders(rawHeaders: string): HttpHeadersAuditResult {
  const parsedHeaders: Record<string, string> = {};
  const lines = rawHeaders.split(/\r?\n/);

  for (const rawLine of lines) {
    const line = rawLine.trim();
    if (!line || /^HTTP\/\d(?:\.\d)?\s+\d{3}/i.test(line)) {
      continue;
    }
    const colonIdx = line.indexOf(':');
    if (colonIdx <= 0) continue;

    const name = line.slice(0, colonIdx).trim().toLowerCase();
    const value = line.slice(colonIdx + 1).trim();
    if (!name) continue;

    if (parsedHeaders[name]) {
      parsedHeaders[name] = `${parsedHeaders[name]}, ${value}`;
    } else {
      parsedHeaders[name] = value;
    }
  }

  const findings: HeaderAuditFinding[] = [];

  // 1. Strict-Transport-Security (20 pts)
  const hsts = parsedHeaders['strict-transport-security'] ?? null;
  if (!hsts) {
    findings.push({
      id: 'hsts',
      header: 'Strict-Transport-Security',
      category: 'security',
      present: false,
      value: null,
      status: 'fail',
      pointsEarned: 0,
      maxPoints: 20,
      message:
        'Ausente. Permite ataques de degradación HTTPS (SSL stripping) en la primera conexión.',
      remediation:
        'Strict-Transport-Security: max-age=63072000; includeSubDomains; preload',
    });
  } else {
    const maxAgeMatch = /max-age\s*=\s*(\d+)/i.exec(hsts);
    const maxAge = maxAgeMatch ? Number(maxAgeMatch[1]) : 0;
    const hasSubDomains = /includesubdomains/i.test(hsts);
    if (maxAge >= 31536000 && hasSubDomains) {
      findings.push({
        id: 'hsts',
        header: 'Strict-Transport-Security',
        category: 'security',
        present: true,
        value: hsts,
        status: 'pass',
        pointsEarned: 20,
        maxPoints: 20,
        message: `HSTS robusto activo (max-age=${maxAge} s con includeSubDomains).`,
        remediation:
          'Strict-Transport-Security: max-age=63072000; includeSubDomains; preload',
      });
    } else {
      findings.push({
        id: 'hsts',
        header: 'Strict-Transport-Security',
        category: 'security',
        present: true,
        value: hsts,
        status: 'warning',
        pointsEarned: 12,
        maxPoints: 20,
        message:
          'HSTS presente pero debilitado: OWASP recomienda max-age >= 31536000 (1 año) e includeSubDomains.',
        remediation:
          'Strict-Transport-Security: max-age=63072000; includeSubDomains; preload',
      });
    }
  }

  // 2. Content-Security-Policy (25 pts)
  const csp = parsedHeaders['content-security-policy'] ?? null;
  if (!csp) {
    findings.push({
      id: 'csp',
      header: 'Content-Security-Policy',
      category: 'security',
      present: false,
      value: null,
      status: 'fail',
      pointsEarned: 0,
      maxPoints: 25,
      message:
        'Ausente. Sin CSP, el navegador no restringe orígenes de scripts/objetos ante inyecciones XSS.',
      remediation:
        "Content-Security-Policy: default-src 'self'; script-src 'self'; object-src 'none'; frame-ancestors 'none'; upgrade-insecure-requests",
    });
  } else {
    const hasUnsafeInline = /'unsafe-inline'/i.test(csp);
    const hasUnsafeEval = /'unsafe-eval'/i.test(csp);
    const hasWildcard = /(?:default-src|script-src)[^;]*\s\*(?:\s|;|$)/i.test(csp);
    if (hasUnsafeInline || hasUnsafeEval || hasWildcard) {
      const issues: string[] = [];
      if (hasUnsafeInline) issues.push("'unsafe-inline'");
      if (hasUnsafeEval) issues.push("'unsafe-eval'");
      if (hasWildcard) issues.push('comodín "*"');
      findings.push({
        id: 'csp',
        header: 'Content-Security-Policy',
        category: 'security',
        present: true,
        value: csp,
        status: 'warning',
        pointsEarned: 12,
        maxPoints: 25,
        message: `CSP presente pero contiene directivas inseguras: ${issues.join(', ')}.`,
        remediation:
          "Content-Security-Policy: default-src 'self'; script-src 'self'; object-src 'none'; frame-ancestors 'none'; upgrade-insecure-requests",
      });
    } else {
      findings.push({
        id: 'csp',
        header: 'Content-Security-Policy',
        category: 'security',
        present: true,
        value: csp,
        status: 'pass',
        pointsEarned: 25,
        maxPoints: 25,
        message: 'Política CSP estricta sin unsafe-inline, unsafe-eval ni comodines peligrosos.',
        remediation:
          "Content-Security-Policy: default-src 'self'; script-src 'self'; object-src 'none'; frame-ancestors 'none'; upgrade-insecure-requests",
      });
    }
  }

  // 3. X-Content-Type-Options (15 pts)
  const xcto = parsedHeaders['x-content-type-options'] ?? null;
  if (!xcto) {
    findings.push({
      id: 'xcto',
      header: 'X-Content-Type-Options',
      category: 'security',
      present: false,
      value: null,
      status: 'fail',
      pointsEarned: 0,
      maxPoints: 15,
      message: 'Ausente. Permite MIME-sniffing por el navegador y ejecución accidental de archivos subidos.',
      remediation: 'X-Content-Type-Options: nosniff',
    });
  } else if (xcto.toLowerCase() === 'nosniff') {
    findings.push({
      id: 'xcto',
      header: 'X-Content-Type-Options',
      category: 'security',
      present: true,
      value: xcto,
      status: 'pass',
      pointsEarned: 15,
      maxPoints: 15,
      message: 'Protección anti-MIME sniffing configurada correctamente (nosniff).',
      remediation: 'X-Content-Type-Options: nosniff',
    });
  } else {
    findings.push({
      id: 'xcto',
      header: 'X-Content-Type-Options',
      category: 'security',
      present: true,
      value: xcto,
      status: 'warning',
      pointsEarned: 5,
      maxPoints: 15,
      message: `Valor no estándar ("${xcto}"). El único valor válido es "nosniff".`,
      remediation: 'X-Content-Type-Options: nosniff',
    });
  }

  // 4. X-Frame-Options (10 pts)
  const xfo = parsedHeaders['x-frame-options'] ?? null;
  const cspHasFrameAncestors =
    csp !== null && /frame-ancestors\s+('none'|'self')/i.test(csp);

  if (xfo && /^(deny|sameorigin)$/i.test(xfo.trim())) {
    findings.push({
      id: 'xfo',
      header: 'X-Frame-Options',
      category: 'security',
      present: true,
      value: xfo,
      status: 'pass',
      pointsEarned: 10,
      maxPoints: 10,
      message: `Protección anti-Clickjacking activa (${xfo.toUpperCase()}).`,
      remediation: 'X-Frame-Options: DENY',
    });
  } else if (!xfo && cspHasFrameAncestors) {
    findings.push({
      id: 'xfo',
      header: 'X-Frame-Options',
      category: 'security',
      present: false,
      value: null,
      status: 'pass',
      pointsEarned: 10,
      maxPoints: 10,
      message:
        'Cubierto mediante CSP frame-ancestors moderno (puedes añadir X-Frame-Options: DENY para navegadores heredados).',
      remediation: 'X-Frame-Options: DENY',
    });
  } else if (xfo) {
    findings.push({
      id: 'xfo',
      header: 'X-Frame-Options',
      category: 'security',
      present: true,
      value: xfo,
      status: 'warning',
      pointsEarned: 5,
      maxPoints: 10,
      message: `Valor obsoleto o no recomendado ("${xfo}"). Usa DENY o SAMEORIGIN junto a CSP frame-ancestors.`,
      remediation: 'X-Frame-Options: DENY',
    });
  } else {
    findings.push({
      id: 'xfo',
      header: 'X-Frame-Options',
      category: 'security',
      present: false,
      value: null,
      status: 'fail',
      pointsEarned: 0,
      maxPoints: 10,
      message:
        'Ausente (y sin CSP frame-ancestors). La aplicación puede embeberse en iframes maliciosos (Clickjacking).',
      remediation: 'X-Frame-Options: DENY',
    });
  }

  // 5. Referrer-Policy (10 pts)
  const referrer = parsedHeaders['referrer-policy'] ?? null;
  const safeReferrers = new Set([
    'no-referrer',
    'same-origin',
    'strict-origin',
    'strict-origin-when-cross-origin',
  ]);
  if (!referrer) {
    findings.push({
      id: 'referrer-policy',
      header: 'Referrer-Policy',
      category: 'security',
      present: false,
      value: null,
      status: 'fail',
      pointsEarned: 0,
      maxPoints: 10,
      message:
        'Ausente. Puede filtrar rutas internas o parámetros de consulta sensibles a terceros en el encabezado Referer.',
      remediation: 'Referrer-Policy: strict-origin-when-cross-origin',
    });
  } else if (safeReferrers.has(referrer.toLowerCase())) {
    findings.push({
      id: 'referrer-policy',
      header: 'Referrer-Policy',
      category: 'security',
      present: true,
      value: referrer,
      status: 'pass',
      pointsEarned: 10,
      maxPoints: 10,
      message: `Política de Referrer segura configurada (${referrer}).`,
      remediation: 'Referrer-Policy: strict-origin-when-cross-origin',
    });
  } else {
    findings.push({
      id: 'referrer-policy',
      header: 'Referrer-Policy',
      category: 'security',
      present: true,
      value: referrer,
      status: 'warning',
      pointsEarned: 4,
      maxPoints: 10,
      message: `Política permisiva ("${referrer}"). Considera strict-origin-when-cross-origin o no-referrer.`,
      remediation: 'Referrer-Policy: strict-origin-when-cross-origin',
    });
  }

  // 6. Permissions-Policy (10 pts)
  const permissions =
    parsedHeaders['permissions-policy'] ?? parsedHeaders['feature-policy'] ?? null;
  if (!permissions) {
    findings.push({
      id: 'permissions-policy',
      header: 'Permissions-Policy',
      category: 'security',
      present: false,
      value: null,
      status: 'fail',
      pointsEarned: 0,
      maxPoints: 10,
      message:
        'Ausente. No restringe el acceso a APIs sensibles del navegador (cámara, micrófono, geolocalización).',
      remediation:
        'Permissions-Policy: geolocation=(), camera=(), microphone=(), payment=()',
    });
  } else {
    findings.push({
      id: 'permissions-policy',
      header: 'Permissions-Policy',
      category: 'security',
      present: true,
      value: permissions,
      status: 'pass',
      pointsEarned: 10,
      maxPoints: 10,
      message: 'Restricciones explícitas de capacidades del navegador activas.',
      remediation:
        'Permissions-Policy: geolocation=(), camera=(), microphone=(), payment=()',
    });
  }

  // 7. Fuga de información de fingerprinting (Server, X-Powered-By, X-AspNet-Version) (10 pts)
  const leakCandidates = [
    { key: 'server', label: 'Server' },
    { key: 'x-powered-by', label: 'X-Powered-By' },
    { key: 'x-aspnet-version', label: 'X-AspNet-Version' },
    { key: 'x-aspnetmvc-version', label: 'X-AspNetMvc-Version' },
  ];

  const exposedLeaks = leakCandidates
    .filter((item) => Boolean(parsedHeaders[item.key]))
    .map((item) => `${item.label}: ${parsedHeaders[item.key]}`);

  if (exposedLeaks.length === 0) {
    findings.push({
      id: 'info-leak',
      header: 'Server / X-Powered-By (Fingerprinting)',
      category: 'info-leak',
      present: false,
      value: null,
      status: 'pass',
      pointsEarned: 10,
      maxPoints: 10,
      message:
        'Sin fuga de versiones de servidor ni framework en cabeceras de respuesta.',
      remediation:
        "# Nginx: server_tokens off;\n# Express: app.disable('x-powered-by');\n# Apache: ServerTokens Prod / ServerSignature Off",
    });
  } else if (exposedLeaks.length === 1) {
    findings.push({
      id: 'info-leak',
      header: 'Server / X-Powered-By (Fingerprinting)',
      category: 'info-leak',
      present: true,
      value: exposedLeaks.join(' | '),
      status: 'warning',
      pointsEarned: 4,
      maxPoints: 10,
      message: `Se expone tecnología/versión del backend (${exposedLeaks[0]}), facilitando reconocimiento de CVEs.`,
      remediation:
        "# Nginx: server_tokens off;\n# Express: app.disable('x-powered-by');\n# Apache: ServerTokens Prod / ServerSignature Off",
    });
  } else {
    findings.push({
      id: 'info-leak',
      header: 'Server / X-Powered-By (Fingerprinting)',
      category: 'info-leak',
      present: true,
      value: exposedLeaks.join(' | '),
      status: 'fail',
      pointsEarned: 0,
      maxPoints: 10,
      message: `Múltiples headers revelan el stack y versiones exactas (${exposedLeaks.length} hallazgos), acelerando explotación dirigida.`,
      remediation:
        "# Nginx: server_tokens off;\n# Express: app.disable('x-powered-by');\n# Apache: ServerTokens Prod / ServerSignature Off",
    });
  }

  const totalParsedHeaders = Object.keys(parsedHeaders).length;
  const rawScore = findings.reduce((acc, item) => acc + item.pointsEarned, 0);
  const score = totalParsedHeaders === 0 ? 0 : Math.max(0, Math.min(100, rawScore));

  return {
    totalParsedHeaders,
    parsedHeaders,
    score,
    grade: computeGrade(score),
    findings,
  };
}

// ============================================================================
// 4. GENERADOR DE CONTENT-SECURITY-POLICY (CSP)
// ============================================================================

export interface CspDirectiveSources {
  self: boolean;
  none: boolean;
  unsafeInline: boolean;
  unsafeEval: boolean;
  wildcard: boolean;
  https: boolean;
  data: boolean;
  customDomains: string;
}

export interface CspConfig {
  defaultSrc: CspDirectiveSources;
  scriptSrc: CspDirectiveSources;
  styleSrc: CspDirectiveSources;
  imgSrc: CspDirectiveSources;
  frameAncestors: CspDirectiveSources;
  objectSrcNone: boolean;
  upgradeInsecureRequests: boolean;
}

export interface CspWarning {
  id: string;
  directive: string;
  token: string;
  severity: 'critical' | 'high' | 'medium';
  message: string;
}

export interface CspBuildResult {
  headerName: 'Content-Security-Policy';
  headerValue: string;
  fullHeader: string;
  metaTag: string;
  warnings: CspWarning[];
  securityRating: 'strict' | 'moderate' | 'unsafe';
}

export function createEmptyDirective(
  overrides: Partial<CspDirectiveSources> = {}
): CspDirectiveSources {
  return {
    self: false,
    none: false,
    unsafeInline: false,
    unsafeEval: false,
    wildcard: false,
    https: false,
    data: false,
    customDomains: '',
    ...overrides,
  };
}

export const DEFAULT_STRICT_CSP_CONFIG: CspConfig = {
  defaultSrc: createEmptyDirective({ self: true }),
  scriptSrc: createEmptyDirective({ self: true }),
  styleSrc: createEmptyDirective({ self: true }),
  imgSrc: createEmptyDirective({ self: true, https: true }),
  frameAncestors: createEmptyDirective({ none: true }),
  objectSrcNone: true,
  upgradeInsecureRequests: true,
};

export interface CspPreset {
  id: string;
  label: string;
  badge: string;
  config: CspConfig;
}

export const CSP_PRESETS: CspPreset[] = [
  {
    id: 'strict-spa',
    label: 'Estricto (SPA Segura)',
    badge: 'Recomendado',
    config: DEFAULT_STRICT_CSP_CONFIG,
  },
  {
    id: 'balanced-cdn',
    label: 'Balanceado (CDN + Imágenes)',
    badge: 'Intermedio',
    config: {
      defaultSrc: createEmptyDirective({ self: true }),
      scriptSrc: createEmptyDirective({
        self: true,
        customDomains: 'https://cdn.example.com',
      }),
      styleSrc: createEmptyDirective({
        self: true,
        customDomains: 'https://fonts.googleapis.com',
      }),
      imgSrc: createEmptyDirective({ self: true, https: true, data: true }),
      frameAncestors: createEmptyDirective({ self: true }),
      objectSrcNone: true,
      upgradeInsecureRequests: true,
    },
  },
  {
    id: 'unsafe-demo',
    label: 'Permisivo (Demo Insegura)',
    badge: 'Riesgo XSS',
    config: {
      defaultSrc: createEmptyDirective({ self: true, wildcard: true }),
      scriptSrc: createEmptyDirective({
        self: true,
        unsafeInline: true,
        unsafeEval: true,
      }),
      styleSrc: createEmptyDirective({ self: true, unsafeInline: true }),
      imgSrc: createEmptyDirective({ wildcard: true, data: true }),
      frameAncestors: createEmptyDirective({ wildcard: true }),
      objectSrcNone: false,
      upgradeInsecureRequests: false,
    },
  },
];

function serializeDirective(
  directiveName: string,
  sources: CspDirectiveSources,
  warnings: CspWarning[]
): string | null {
  if (sources.none) {
    return `${directiveName} 'none'`;
  }

  const tokens: string[] = [];
  if (sources.self) tokens.push("'self'");
  if (sources.unsafeInline) {
    tokens.push("'unsafe-inline'");
    const isCritical = directiveName === 'script-src' || directiveName === 'default-src';
    warnings.push({
      id: `${directiveName}-unsafe-inline`,
      directive: directiveName,
      token: "'unsafe-inline'",
      severity: isCritical ? 'critical' : 'medium',
      message: isCritical
        ? `${directiveName} permite 'unsafe-inline', lo que debilita drásticamente la mitigación de XSS. Usa nonces o hashes SHA-256.`
        : `${directiveName} permite 'unsafe-inline' (inyección de estilos inline). Considera mover estilos a hojas externas o usar nonces.`,
    });
  }
  if (sources.unsafeEval) {
    tokens.push("'unsafe-eval'");
    warnings.push({
      id: `${directiveName}-unsafe-eval`,
      directive: directiveName,
      token: "'unsafe-eval'",
      severity: 'critical',
      message: `${directiveName} habilita 'unsafe-eval' (eval(), new Function()), elevando el impacto de cualquier fallo DOM-XSS.`,
    });
  }
  if (sources.wildcard) {
    tokens.push('*');
    const isHigh =
      directiveName === 'default-src' ||
      directiveName === 'script-src' ||
      directiveName === 'frame-ancestors';
    warnings.push({
      id: `${directiveName}-wildcard`,
      directive: directiveName,
      token: '*',
      severity: isHigh ? 'high' : 'medium',
      message: `${directiveName} utiliza el comodín "*", permitiendo cualquier origen externo sin restricción.`,
    });
  }
  if (sources.https) tokens.push('https:');
  if (sources.data) {
    tokens.push('data:');
    if (directiveName === 'script-src' || directiveName === 'default-src') {
      warnings.push({
        id: `${directiveName}-data`,
        directive: directiveName,
        token: 'data:',
        severity: 'high',
        message: `${directiveName} permite URIs "data:", vector conocido para evadir filtros e inyectar scripts ejecutables.`,
      });
    }
  }

  const customList = sources.customDomains
    .split(/[\s,]+/)
    .map((entry) => entry.replace(/[;<>"]/g, '').trim())
    .filter(Boolean);

  for (const domain of customList) {
    tokens.push(domain);
    if (domain === '*') {
      warnings.push({
        id: `${directiveName}-custom-wildcard`,
        directive: directiveName,
        token: '*',
        severity: 'high',
        message: `Dominio personalizado "*" en ${directiveName} abre la política a cualquier origen.`,
      });
    } else if (/^http:\/\//i.test(domain)) {
      warnings.push({
        id: `${directiveName}-http-${domain}`,
        directive: directiveName,
        token: domain,
        severity: 'medium',
        message: `El origen "${domain}" en ${directiveName} usa HTTP sin cifrar (riesgo de MITM y contenido mixto).`,
      });
    }
  }

  if (tokens.length === 0) {
    return null;
  }

  const deduped = Array.from(new Set(tokens));
  return `${directiveName} ${deduped.join(' ')}`;
}

export function buildCspHeader(config: CspConfig): CspBuildResult {
  const warnings: CspWarning[] = [];
  const directives: string[] = [];

  const entries: Array<[string, CspDirectiveSources]> = [
    ['default-src', config.defaultSrc],
    ['script-src', config.scriptSrc],
    ['style-src', config.styleSrc],
    ['img-src', config.imgSrc],
    ['frame-ancestors', config.frameAncestors],
  ];

  for (const [name, src] of entries) {
    const serialized = serializeDirective(name, src, warnings);
    if (serialized) {
      directives.push(serialized);
    }
  }

  if (config.objectSrcNone) {
    directives.push("object-src 'none'");
  }

  if (config.upgradeInsecureRequests) {
    directives.push('upgrade-insecure-requests');
  }

  const headerValue = directives.join('; ');
  const fullHeader = `Content-Security-Policy: ${headerValue}`;
  const metaTag = `<meta http-equiv="Content-Security-Policy" content="${headerValue.replace(/"/g, '&quot;')}">`;

  let securityRating: CspBuildResult['securityRating'] = 'strict';
  if (warnings.some((w) => w.severity === 'critical' || w.severity === 'high')) {
    securityRating = 'unsafe';
  } else if (warnings.length > 0) {
    securityRating = 'moderate';
  }

  return {
    headerName: 'Content-Security-Policy',
    headerValue,
    fullHeader,
    metaTag,
    warnings,
    securityRating,
  };
}
