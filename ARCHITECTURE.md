# CyberKit Architecture and Documentation

## 1. Local vs Server/Provider Processing
CyberKit employs a hybrid processing model to prioritize privacy and security:
- **Local Processing (Client-Side)**: Password generation, strength analysis (zxcvbn), encoding/decoding, UUID/token generation, hashing/HMAC, file triage (EXIF, magic bytes, entropy, strings), secret scanning, IOC extraction, and JWT parsing/verification (HMAC/RSA/ECDSA/RSA-PSS). These never leave the browser.
- **Server Processing (Next.js API Routes)**: Website security audits, Domain/IP intelligence (DNS, DoH propagation, RDAP, FCrDNS, ipwho.is, Shodan InternetDB, RIPEstat BGP/RPKI), CVE/KEV/EPSS/OSV lookups, opt-in IOC enrichment, encrypted Cloud Sync / Share envelopes, and Watchlist re-audits. The server acts as a hardened proxy (`scanner.ts`) to hide the user's IP from upstream providers and aggregate results.
- **Provider Policy**: Server requests to external providers drop user-identifying information (IP, hostname) from logging. 

## 2. Limitations and Confidence
- **Heuristic Suggestions**: Transform pipelines and format detection (e.g., Base64, Hex) use regex and heuristics, providing a "Confidence" score (Low/Medium/High). It is not deterministic.
- **IP Geolocation**: Geolocation provided by ipwho.is over HTTPS is approximate and should never be treated as a precise physical address. The earlier provider refused HTTPS on its free tier, so the target under investigation travelled in cleartext.
- **Threat Intel Limits**: Unauthenticated external lookups may hit rate limits. The application handles these gracefully with partial degradation.

## 3. Threat Model
- **Server-Side Request Forgery (SSRF)**: Mitigated by `resolveAndBlockPrivateIp` which actively blocks `127.0.0.0/8`, `10.0.0.0/8`, `169.254.0.0/16`, `100.64.0.0/10`, `198.18.0.0/15`, IPv4-mapped IPv6, NAT64 (`64:ff9b::/96`), 6to4 (`2002::/16`), and decimal/octal/hex encoded IPs, while pinning outbound connections to the verified IP.
- **Cross-Site Request Forgery (CSRF)**: Mutating JSON API routes reject cross-site browser requests via `Sec-Fetch-Site` / `Origin` enforcement in `parseJsonBody`.
- **Cross-Site Scripting (XSS)**: Mitigated by React's default escaping and strict Content Security Policy (CSP).
- **Data Leakage**: The custom JSON logger (`logger.ts`) explicitly deletes sensitive inputs (passwords, tokens, target URLs, IPs) before logging.
- **Rate Limiting**: Durable IP and Target-based rate limiting via Redis (Upstash) with an in-memory fallback.

## 4. Data Flow
1. **Input**: User submits data via React UI.
2. **Validation**: Client-side parsing and format validation.
3. **Execution**: 
   - If local tool: processed immediately in browser memory.
   - If server tool: hits `/api/*` route.
4. **Server Proxying**: Request passes through `scanner.ts` -> Rate Limit check -> Private IP SSRF check -> External Fetch -> JSON Response Normalization.
5. **Output**: Result model normalizes data into a standard schema (Findings, Evidence, Source) and presents it to the user.

## 5. Retention and Provider Policy
- **Cloud Sync & Encrypted Share**: Workspaces synced to Redis and shared audit reports use client-side AES-256-GCM envelopes. The server NEVER sees plaintext or decryption keys. Audit saves the share ID, revocation token, and expiry in the creating browser so the creator can revoke the link after reloading. The decryption key stays in the URL fragment, and the server stores only a SHA-256 hash of the revocation token.
- **Expiry**: Cloud Sync envelopes expire after 30 days by default (`CLOUD_SYNC_RETENTION_DAYS`, 1–90 days); encrypted share links expire after 7 days.
- **History Export**: Password, secret, JWT, file triage/hash, IOC, HMAC, and random-string tools are explicitly excluded from local history, reports, exports, and Cloud Sync.

## 6. Self-Hosting
CyberKit can be self-hosted securely:
1. Clone the repository.
2. Copy `.env.example` to `.env.local` and provide optional API keys (Shodan, VirusTotal, AbuseIPDB, URLhaus).
3. Provide `UPSTASH_REDIS_REST_URL` and `TOKEN` for distributed rate-limiting and Cloud Sync. If omitted, the app falls back to in-memory processing gracefully.
4. Run `npm install`, then `npm run build`, and `npm start`.

## 7. Version Matrix
- **Node.js**: `>=20.9.0` (LTS recommended)
- **Next.js**: `^16.4.6`
- **React**: `^19.2.8`

## 8. Workspace Matrix
| Tool Area | Category | Processing | Status |
| :--- | :--- | :--- | :--- |
| Website Audit | Core | Server | Stable |
| Domain / IP Intelligence | Core | Server | Stable |
| File Triage & IOC Analysis | Core | Local (opt-in enrichment) | Stable |
| Secret Scanner | Core | Local | Stable |
| CVE / KEV / EPSS Intelligence | Core | Server | Stable |
| JWT Inspector | Core | Local | Stable |
| Password Security | Core | Local (k-anon HIBP) | Stable |
| Network Workbench | Utility | Local | Stable |
| Hash & Crypto Workbench | Utility | Local | Stable |
| Data Transformation | Utility | Local | Stable |
| CTF Decoder Workbench | Utility | Local | Stable |

## 9. Coverage Matrix
| Module | Type | Coverage Focus |
| :--- | :--- | :--- |
| `scanner.ts` | Unit | SSRF prevention, timeouts, limits |
| `routes.ts` | Unit | API endpoint schema & mocked fetches |
| `privacy-critical.ts` | Unit | Redaction, safe exports |
| `utility-workbenches.ts` | Unit | Pure local processing logic |
| `e2e/workflows.spec.ts` | E2E | Priority page loads |
| `e2e/ux.spec.ts` | E2E | Keyboard, Accessibility, Mobile |
| `e2e/privacy.spec.ts` | E2E | No credentials in DOM or storage |
