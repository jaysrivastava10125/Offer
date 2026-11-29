# OfferTrust — Secure Recruitment Offer Verification & Fraud Detection Platform

OfferTrust is a full-stack **Next.js 16 (App Router) + TypeScript + Firebase + Google Cloud** platform that verifies recruitment offer letters, detects document tampering and fake offers, enforces **candidate-controlled field-level consent** before any HR compensation review, and protects due process with **cryptographically locked Evidence Bundles** and **separation-of-duties** blacklist governance.

---

## 1. Problem & Solution

Recruitment fraud hurts both candidates (fake offer scams, advance-fee fraud, impersonated domains) and employers (forged offer letters used in salary negotiation, inflated CTC claims). Existing checks either leak sensitive candidate compensation data without consent or rely on opaque AI scores without deterministic proof.

OfferTrust solves this with four pillars:

1. **Multi-Stage Document Forensics & Deterministic CTC Verification:** Combines SHA-256 hashing, `pdf-lib` structural forensics, bounded Google Cloud Vision OCR, prompt-injection-hardened Gemini AI extraction, and deterministic arithmetic/ground-truth verification.
2. **Candidate-Controlled Field-Level Consent:** HR reviewers never see compensation or offer details unless the candidate explicitly grants field-level access (`authenticityStatus`, `verifiedCtc`, `fixedVariableBreakdown`, `role`, `issuer`). Revocation or expiry blocks access immediately (fail-closed).
3. **Verified Company Anchoring:** Companies verify domain ownership via DNS `TXT` records and Platform Admin review before anchoring ground-truth offers or inviting HR reviewers.
4. **Due-Process Fraud & Blacklist Governance:** Blacklisting is impossible on AI suspicion alone. It requires a cryptographically locked (`manifestSha256`) Evidence Bundle backed by qualifying deterministic/attested proof, enforced separation of duties, and a built-in candidate appeal workflow.

---

## 2. User Roles & Capabilities

| Role                 | Capabilities                                                                                                                                                                                                                                                               |
| -------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **`CANDIDATE`**      | Upload offer PDFs, view forensic & CTC verification verdicts, download own PDFs, grant/partially approve/deny/revoke HR consent requests, inspect HR access audit history, submit `.eml`/offer fraud reports, submit appeals against blacklist decisions.                  |
| **`HR`**             | Accept company-admin invites, request field-level consent from candidates, view consented offer projections (strictly scoped to approved fields & logged to audit trail), submit fraud reports.                                                                            |
| **`COMPANY_ADMIN`**  | Apply for company verification, trigger DNS `TXT` domain verification, invite/revoke HR members, register ground-truth company offers for deterministic matching.                                                                                                          |
| **`PLATFORM_ADMIN`** | Review & approve/reject company applications, provision company admins, manage user status (suspend/reactivate — self-suspension blocked), assemble & lock Evidence Bundles, issue blacklist decisions (with separation-of-duties enforcement), resolve candidate appeals. |

> **Security note:** `PLATFORM_ADMIN` and `COMPANY_ADMIN` are never self-assignable via public registration.

---

## 3. Architecture Overview

```mermaid
flowchart LR
    U[Browser UI - Next.js 16 App Router] -->|HttpOnly Session Cookie + CSRF Origin| API[Next.js Route Handlers]
    API --> AUTH[Firebase Admin Auth & RBAC]
    API --> FS[(Cloud Firestore)]
    API --> GCS[(Firebase Storage - Private)]
    API --> OCR[Google Cloud Vision OCR]
    API --> GEM[Gemini AI Extraction + 7d TTL Cache]
    API --> DNS[Node DNS TXT Resolver]
```

### Core Modules (`src/lib/`)

- `src/lib/auth/` — Session cookie verification, CSRF origin checks (`assertTrustedOrigin`), RBAC permission map (`requirePermission`, `assertCompanyMembership`, `assertResourceOwner`), auth service.
- `src/lib/companies/` — Company onboarding, DNS `TXT` domain ownership verification, HR invite lifecycle, admin provisioning, user suspension with refresh-token revocation.
- `src/lib/forensics/` — PDF upload validation, SHA-256 hashing, `pdf-lib` metadata/font/overlay inspection, normalized text shingling & duplicate detection.
- `src/lib/verification/` — Deterministic CTC arithmetic checks (`sumCheckStatus`, `wordsVsNumbersStatus`), company ground-truth matching, and verdict computation.
- `src/lib/consent/` — Field-level consent projection (`buildConsentedOfferProjection`), fail-closed active consent verification + atomic audit log writes.
- `src/lib/evidence/` — `.eml` email header/SPF/DKIM/DMARC/domain-spoof parser, canonical SHA-256 Evidence Bundle locking, blacklist guardrails, and appeal resolution.
- `src/lib/adapters/` — Firebase Admin/Client SDK wrappers, Gemini AI gateway, Cloud Vision OCR gateway, DNS resolver.

---

## 4. Offer Verification Pipeline

1. **Upload & Validation:** Enforces PDF magic bytes, max file size, rate limiting, and computes SHA-256 digest.
2. **Structural PDF Forensics (`pdf-lib`):** Extracts producer/creator metadata (e.g., Canva/editor flags), font diversity, baseline offsets, and suspicious whiteout/overlay rectangles as non-conclusive forensic signals.
3. **Bounded OCR (`@google-cloud/vision`):** Processes up to `MAX_OCR_PDF_PAGES = 5` pages with a 15s timeout when embedded text extraction is insufficient.
4. **Hardened AI Extraction (`@google/genai`):** Wraps untrusted document text in `<UNTRUSTED_DOCUMENT_TEXT>` delimiters to mitigate prompt injection, extracts structured compensation/issuer fields, and caches results for 7 days keyed by `SHA256(sha256:normalizedTextHash)_v1.0.0`.
5. **Deterministic CTC & Ground-Truth Verification:** Checks component sum math (`base + hra + allowances + employerPf` vs stated fixed/total CTC), words-vs-numbers consistency, and verified company ground-truth records.
6. **Duplicate / Near-Duplicate Analysis:** Detects exact SHA-256 matches and shingle-based near-duplicates across submitted documents.

---

## 5. Candidate Consent & Privacy Model

- **Zero Default Exposure:** HR users cannot read any offer compensation data before an active consent grant exists.
- **Granular Field Scopes:** Candidates can approve all fields or selectively approve/deny individual scopes (`authenticityStatus`, `verifiedCtc`, `fixedVariableBreakdown`, `role`, `issuer`).
- **Fail-Closed Enforcement:** `REVOKED` or expired (`expiresAt <= now`) grants immediately return `403 FORBIDDEN`. If writing the `ConsentAccessLog` audit record fails, access is denied rather than leaking data unaudited.
- **Full Transparency:** Candidates can inspect every HR access event via `/api/consent/access-history`.

---

## 6. Fraud Reporting, Evidence Bundles & Appeals

- **`.eml` Forensic Parsing:** Inspects `Authentication-Results` (SPF/DKIM/DMARC), `From`/`Return-Path`/`Reply-To` alignment, and domain similarity.
- **Locked Evidence Bundles:** An Evidence Bundle is canonicalized and hashed (`manifestSha256`) upon locking. Any post-lock tampering triggers `409 EVIDENCE_HASH_MISMATCH`.
- **Blacklist Guardrails:**
  - Cannot blacklist on AI suspicion alone — requires qualifying deterministic or verified company-attested proof (`QUALIFIED` bundle).
  - Bundle must be cryptographically locked.
  - **Separation of duties:** The user who filed the originating fraud report cannot approve the blacklist decision (`BLACKLIST_SEPARATION_OF_DUTIES_VIOLATION`).
- **Appeals:** Only the blacklisted candidate can submit an appeal, which Platform Admins can resolve as `UPHELD` or `OVERTURNED`.

---

## 7. Security Architecture & Hardening

### Enforced Security Invariants

- Server-side Firebase Admin token & session cookie verification on every protected route (`HttpOnly`, `SameSite=Strict`, `Secure` in production).
- CSRF origin validation (`assertTrustedOrigin`) on all state-changing routes using `ALLOWED_ORIGINS`.
- Sliding-window rate limiting (`src/lib/rate-limit.ts`) on registration, session, logout, offer upload, consent requests, fraud reports, and appeals.
- Strict Zod `.strict()` schema validation + `parseJsonBody` + `toErrorResponse` sanitization (never leaks stack traces or internal file paths).
- Security headers in `next.config.ts`: `Content-Security-Policy`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy`, `Permissions-Policy`, and production `Strict-Transport-Security`.
- Firebase Storage (`storage.rules`) denies all direct client reads/writes (`allow read, write: if false`).
- `revokeRefreshTokens` invoked on user suspension and HR membership revocation.

### Known Dependency Advisory (`@grpc/grpc-js`)

- `npm audit` reports 4 high-severity advisories on `@grpc/grpc-js` (transitive dependency via `firebase@13.4.0` → `@firebase/firestore`, advisories `GHSA-m9gg-hp2v-232j` and `GHSA-f596-whhp-79r4`).
- `npm audit fix --force` is intentionally **not** applied because it would downgrade `firebase` to `9.14.0` (breaking).
- **Mitigation:** Firestore gRPC transport is used strictly server-side via Firebase Admin/server gateways, never exposed as an unauthenticated gRPC server, and all API errors are sanitized through `toErrorResponse` so internal server errors are never leaked to clients.

---

## 8. Performance & Caching

- **Gemini Extraction Cache:** 7-day TTL cache keyed by document SHA-256 + normalized text hash + pipeline version (`v1.0.0`), avoiding redundant LLM calls on re-uploads or identical templates.
- **Bounded External Calls:** Cloud Vision OCR capped at 5 pages; request timeouts enforced for Gemini (15s), Vision OCR (15s), and DNS `TXT` lookups (5s).
- **Pagination:** Offer listings support bounded `limit`/`offset` pagination.

---

## 9. Local Setup & Environment Variables

1. **Install dependencies:**
   ```bash
   npm install
   ```
2. **Configure environment variables:**
   Copy `.env.example` to `.env.local` and fill in your Firebase project, Firebase Admin service account, Gemini API key, and Google Cloud project credentials:
   ```bash
   cp .env.example .env.local
   ```
   > Without `.env.local`, the app still boots and renders all pages, and `GET /api/auth/client-config` reports missing Firebase keys so auth forms display a clear setup banner instead of failing silently.
3. **Run development server:**
   ```bash
   npm run dev
   ```
4. **Build & run production server locally:**
   ```bash
   npm run build
   npm run start
   ```

---

## 10. Scripts, Testing & Coverage

| Script                                  | Purpose                                           |
| --------------------------------------- | ------------------------------------------------- |
| `npm run dev`                           | Start Next.js development server                  |
| `npm run build`                         | Build production bundle (`next build --webpack`)  |
| `npm run start`                         | Start production server (`http://localhost:3000`) |
| `npm run lint`                          | Run ESLint across the repository                  |
| `npm run format:check` / `format:write` | Check or apply Prettier formatting                |
| `npm run typecheck`                     | Run TypeScript `tsc --noEmit`                     |
| `npm test`                              | Run full Vitest suite                             |
| `npm run test:coverage`                 | Run Vitest suite with V8 coverage report          |

### Verified Test Suite

- **20 test files, 79 tests passing, 0 failed:**
  - **Unit tests:** PDF forensics & CTC verification (`forensics-and-ctc.test.ts`), `.eml` & evidence bundle hashing (`eml-and-evidence.test.ts`), env & security primitives (`env-and-security.test.ts`), Google adapters & RBAC (`google-adapters.test.ts`), client registration rollback (`client-registration-flow.test.tsx`).
  - **Integration tests:** Auth API, RBAC & companies, offer upload & ground-truth matching, candidate consent & fail-closed HR review, fraud reporting & blacklist guardrails.
  - **Security & Rules tests:** Firestore security rules (`firestore-rules.test.ts`) + 14 negative security invariant tests (`phase7-negative.test.ts`).
  - **End-to-End API journey:** Full Phases 1–5 journey across all route handlers (`full-platform-journey.test.ts`).
  - **Accessibility (WCAG 2.1 AA):** Automated `axe-core` audits across landing page, auth forms, and all role dashboards (`tests/a11y/*.a11y.test.tsx`) with 0 violations.

---

## 11. CI/CD & Deployment

### GitHub Actions (`.github/workflows/ci.yml`)

Every push and pull request to `main` / `master` runs:

1. `npm ci`
2. `npm run format:check`
3. `npm run lint`
4. `npm run typecheck`
5. `npm test`
6. `npm run build`

### Deployment Options

Because OfferTrust uses Next.js App Router server-side API route handlers, Node.js `node:crypto`/`node:dns`, and `firebase-admin`, deploy to a Node-capable serverless/container runtime:

- **Google Cloud Run (Recommended for full Next.js API + Cloud Vision + Gemini):**
  1. Build and push container image to Artifact Registry (or deploy from source with `gcloud run deploy offertrust --source . --region us-central1`).
  2. Set server-only secrets (`FIREBASE_PRIVATE_KEY`, `FIREBASE_CLIENT_EMAIL`, `GEMINI_API_KEY`) via Cloud Secret Manager.
  3. Set `ALLOWED_ORIGINS` and `APP_BASE_URL` to your Cloud Run HTTPS URL.
  4. Deploy Firestore & Storage rules with `firebase deploy --only firestore:rules,storage`.
- **Firebase App Hosting:**
  Connect the repository in Firebase Console → App Hosting, map the environment secrets in Cloud Secret Manager, and deploy `firestore.rules` and `storage.rules` alongside the backend.

---

## 12. 3-Minute Demo Script

1. **0:00–0:30 — Landing & Security Model (`/`):** Show the OfferTrust overview, role architecture, and `/register` (note `PLATFORM_ADMIN` is never self-selectable).
2. **0:30–1:15 — Company Verification & Ground Truth (`/company-verification`, `/company-admin`):** Show DNS `TXT` domain verification, Platform Admin approval (`/admin`), HR invite, and ground-truth offer anchoring.
3. **1:15–2:00 — Candidate Offer Upload & Forensics (`/offers`):** Upload an offer letter PDF; highlight SHA-256 hashing, `pdf-lib` metadata/font checks, Gemini extraction, and deterministic CTC verification verdict.
4. **2:00–2:35 — Candidate-Controlled Consent (`/consent`, `/hr-review`):** Show HR requesting access, candidate granting partial field-level consent (hiding `fixedVariableBreakdown`), HR seeing only approved fields, and instant `403` block upon revocation.
5. **2:35–3:00 — Fraud Reports, Locked Evidence & Appeals (`/fraud-reports`, `/appeals`):** Submit `.eml` evidence, lock an Evidence Bundle (`manifestSha256`), demonstrate separation-of-duties enforcement, and show candidate appeal resolution.
#   O f f e r T r u s t  
 