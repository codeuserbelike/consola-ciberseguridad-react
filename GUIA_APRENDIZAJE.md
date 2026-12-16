# Guía de Aprendizaje AppSec & Blue Team

Esta guía resume los fundamentos de seguridad defensiva implementados en `consola-ciberseguridad-react` y concluye con 8 preguntas técnicas habituales en entrevistas de ciberseguridad, AppSec e ingeniería frontend segura.

---

## 1. Entropía de Contraseñas: Pool vs. Shannon

### Entropía de espacio de búsqueda (Pool Entropy)
Cuando una contraseña de longitud $L$ se elige de forma uniforme e independiente a partir de un conjunto (pool) de $N$ caracteres posibles, existen $N^L$ combinaciones. La entropía en bits se calcula como:

$$E_{\text{pool}} = L \cdot \log_2(N)$$

Tamaños de pool ASCII típicos:
- Minúsculas (`a-z`): 26
- Mayúsculas (`A-Z`): 26
- Dígitos (`0-9`): 10
- Símbolos ASCII imprimibles: 32
- Pool combinado completo: $N = 94$ ($\log_2(94) \approx 6.55$ bits/carácter)

> **Por qué la longitud gana a la complejidad:** añadir 4 caracteres más a una contraseña de 12 aumenta el espacio de búsqueda en $94^4 \approx 7.8 \times 10^7$ veces, mucho más que sustituir `a` por `@`.

### Entropía de Shannon empírica
La fórmula de pool asume aleatoriedad real, pero falla si el usuario repite caracteres (p. ej., `aaaaaaaaaaaa` tiene $E_{\text{pool}} = 56.4$ bits pero es trivial de adivinar). La entropía de Shannon evalúa la distribución real de frecuencias $p_i$ de cada símbolo observado:

$$H(X) = -\sum_{i} p_i \log_2(p_i), \qquad E_{\text{Shannon}} = L \cdot H(X)$$

Para `aaaaaaaaaaaa`, $p_a = 1 \Rightarrow H(X) = 0$ bits. Combinando entropía de pool, diversidad de Shannon y penalizaciones por palabras filtradas, secuencias (`1234`, `abcd`) y *keyboard walks* (`qwerty`), obtenemos una **entropía efectiva** mucho más realista frente a ataques offline con GPU (e.g., $10^{10}$ intentos/segundo sobre hashes rápidos).

---

## 2. Anatomía de un JWT y Vulnerabilidades Clásicas

Un **JSON Web Token (JWS compacto)** tiene tres segmentos codificados en **Base64URL** separados por puntos:

```text
Base64URL(Header) . Base64URL(Payload) . Signature
```

1. **Header (JOSE):** declara el tipo (`typ: "JWT"`) y el algoritmo criptográfico (`alg`, p. ej. `RS256`, `ES256`, `EdDSA` o `HS256`).
2. **Payload (Claims):** contiene atributos estándar (`sub`, `iss`, `aud`, `iat`, `nbf`, `exp`, `jti`) y claims de negocio.
3. **Signature:** garantiza **integridad y autenticidad** (evita alteración sin la clave), pero **NO confidencialidad**.

### Riesgos críticos auditados
- **`alg: none` (Bypass de firma):** históricamente algunas librerías aceptaban tokens con `"alg": "none"` y firma vacía, permitiendo a un atacante fabricar cualquier payload (`role: "superadmin"`). **Defensa:** fijar explícitamente la lista blanca de algoritmos aceptados en el servidor (nunca confiar en el `alg` del token entrante).
- **Confusión de algoritmos (`RS256` -> `HS256`):** si un servidor espera `RS256` (asimétrico) pero acepta `HS256` (simétrico) usando su clave pública RSA como secreto HMAC, un atacante puede firmar tokens válidos con la clave pública conocida.
- **Ausencia de `exp` o TTL excesivo:** un token robado mediante XSS o logs filtrados permanece útil hasta expirar. Recomendación: Access Tokens cortos (5–15 min) + Refresh Tokens rotatorios con detección de reutilización.
- **Secretos y PII en el payload:** Base64URL es codificación reversible, no cifrado. Si necesitas ocultar datos en tránsito del cliente, usa **JWE** o guarda únicamente un identificador opaco (`sub`).

---

## 3. OWASP Secure Headers

Las cabeceras HTTP de respuesta establecen contratos de defensa en profundidad directamente en el navegador:

| Cabecera | Amenaza que mitiga | Configuración recomendada |
| --- | --- | --- |
| `Strict-Transport-Security` | SSL Stripping / degradación a HTTP | `max-age=63072000; includeSubDomains; preload` |
| `Content-Security-Policy` | XSS, inyección de datos, Clickjacking | `default-src 'self'; script-src 'self'; object-src 'none'; frame-ancestors 'none'` |
| `X-Content-Type-Options` | MIME-type sniffing | `nosniff` |
| `X-Frame-Options` | Clickjacking (navegadores legados) | `DENY` o `SAMEORIGIN` |
| `Referrer-Policy` | Fuga de URLs/tokens en `Referer` | `strict-origin-when-cross-origin` o `no-referrer` |
| `Permissions-Policy` | Abuso de APIs (cámara, mic, GPS) | `geolocation=(), camera=(), microphone=()` |
| Eliminar `Server` / `X-Powered-By` | Reconocimiento de versiones / CVEs | `server_tokens off;` / `app.disable('x-powered-by')` |

---

## 4. Directivas Clave de Content-Security-Policy (CSP)

- **`default-src`:** política base para cualquier directiva *fetch* no especificada.
- **`script-src`:** controla qué JavaScript puede ejecutarse. Evita `'unsafe-inline'` y `'unsafe-eval'`; cuando necesites scripts inline legítimos, utiliza **nonces criptográficos** por petición (`'nonce-<random>'`) o hashes SHA-256.
- **`style-src`:** restringe hojas de estilo CSS para evitar exfiltración vía selectores CSS o manipulación visual.
- **`img-src`:** limita orígenes de imágenes (evita exfiltración silenciosa mediante píxeles de seguimiento a dominios arbitrarios).
- **`frame-ancestors`:** reemplaza modernamente a `X-Frame-Options`, indicando qué orígenes pueden incrustar la página en `<iframe>`.
- **`object-src 'none'`:** bloquea plugins obsoletos (`<object>`, `<embed>`) que pueden evadir CSP.
- **`upgrade-insecure-requests`:** actualiza automáticamente peticiones HTTP internas a HTTPS para prevenir contenido mixto.

---

## 5. `crypto.getRandomValues` vs. `Math.random`

| Aspecto | `Math.random()` | `crypto.getRandomValues()` |
| --- | --- | --- |
| Tipo de generador | PRNG no criptográfico (p. ej. xorshift128+ en V8) | **CSPRNG** alimentado por entropía del SO |
| Predecibilidad | Estado interno recuperable tras observar salidas | Criptográficamente impredecible |
| Uso adecuado | Animaciones, simulaciones, UI | Contraseñas, tokens, nonces CSP, claves |

Además, al mapear enteros de 32 bits a un alfabeto de longitud $N$, usar `val % N` introduce **sesgo de módulo** cuando $2^{32}$ no es divisible por $N$. En `securityEngine.ts` eliminamos este sesgo aplicando **rejection sampling**: descartamos valores $\ge \lfloor 2^{32}/N \rfloor \cdot N$ antes de aplicar el módulo.

---

## 6. Ocho Preguntas y Respuestas de Entrevista (AppSec / Blue Team)

### 1. ¿Cuál es la diferencia entre codificación, cifrado y hashing?
- **Codificación** (Base64URL, URL-encoding) transforma datos para transporte seguro y es 100% reversible sin clave.
- **Cifrado** (AES-GCM, RSA-OAEP) protege confidencialidad y es reversible únicamente con la clave correcta.
- **Hashing** (SHA-256, Argon2id) es unidireccional y sirve para integridad o almacenamiento de contraseñas (con *salt* único y factor de coste alto en el caso de contraseñas).

### 2. ¿Por qué `Argon2id` o `bcrypt` importan junto con la entropía de contraseñas?
La entropía determina cuántas combinaciones debe probar un atacante; el algoritmo de derivación de clave (KDF) determina **cuánto cuesta cada intento**. Frente a MD5/SHA-256 sin salt (miles de millones de intentos/s en GPU), `Argon2id` exige memoria y tiempo por intento, reduciendo órdenes de magnitud la velocidad de cracking offline.

### 3. ¿Un JWT firmado con `RS256` protege los datos del usuario si alguien lo intercepta?
No. Un JWS firmado garantiza que el contenido no fue modificado, pero cualquiera puede decodificar el payload en Base64URL y leer todos sus claims. Además, si es un *bearer token* válido, quien lo intercepte puede suplantar al usuario hasta que expire.

### 4. ¿Cómo mitigas el ataque de confusión de algoritmo (`RS256` -> `HS256`) en JWT?
Especificando explícitamente la lista blanca de algoritmos permitidos en la función de verificación del servidor (por ejemplo `algorithms: ['RS256']`) y separando estrictamente claves públicas/privadas de secretos simétricos. Nunca debe delegarse la elección del algoritmo al campo `header.alg` del token entrante.

### 5. ¿Por qué es mejor almacenar tokens de sesión en cookies `HttpOnly` + `Secure` + `SameSite` que en `localStorage`?
Cualquier vulnerabilidad XSS en la aplicación (o en una dependencia npm comprometida) puede leer `localStorage` directamente mediante JavaScript y exfiltrar el token. Una cookie `HttpOnly` no es accesible desde `document.cookie`, reduciendo el robo directo de credenciales (aunque sigue siendo imprescindible mitigar XSS y CSRF).

### 6. ¿Por qué `'unsafe-inline'` en `script-src` casi invalida la protección XSS de CSP?
Porque la mayoría de payloads XSS clásicos (`<script>alert(1)</script>`, `<img onerror=...>`) consisten en código inline. Si `script-src` incluye `'unsafe-inline'`, el navegador ejecutará esos payloads. La alternativa recomendada es usar `'strict-dynamic'` junto a nonces criptográficos únicos generados por el servidor en cada respuesta.

### 7. ¿Qué protege `HSTS preload` que no protege un `HSTS` normal?
Con HSTS estándar, el navegador no conoce la política en la **primera visita** (TOFU: *Trust On First Use*), dejando una ventana para un ataque MITM / SSL Stripping si el usuario escribe `http://dominio.com`. Incluir el dominio en la lista `preload` embebida en navegadores fuerza HTTPS incluso antes de la primera petición.

### 8. ¿Por qué no debes usar `Math.random()` para generar contraseñas, tokens de recuperación o nonces CSP?
`Math.random()` está optimizado para velocidad, no para impredecibilidad criptográfica: algoritmos como `xorshift128+` permiten reconstruir el estado interno con unas pocas salidas consecutivas (por ejemplo con un solver Z3) y predecir valores futuros o pasados. Para cualquier secreto o nonce se debe usar `crypto.getRandomValues()` en navegador o `crypto.randomBytes()` en Node.js.
