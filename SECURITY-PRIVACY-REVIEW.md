# Security & Privacy Review: Ruflo (Claude Flow)

**Date**: 2026-03-23
**Scope**: Full codebase audit for institutional (FGIM) deployment readiness
**Verdict**: NEEDS REMEDIATION — several critical and high issues found

---

## Executive Summary

Ruflo is a multi-agent AI orchestration platform (TypeScript/Node.js) with an embedded chat UI (SvelteKit, fork of HuggingFace Chat UI) and extensive plugin/agent systems. The codebase has good security tooling built-in (`@claude-flow/security` module) but has configuration-level vulnerabilities that would be **critical in production**.

**Critical issues**: 2 | **High**: 4 | **Medium**: 5 | **Low**: 3

---

## CRITICAL Issues

### C1. Wildcard CORS Headers in Nginx

**File**: `ruflo/src/nginx/nginx.conf:20,34,42`
```nginx
add_header Access-Control-Allow-Origin "*" always;
```
**Risk**: Allows ANY domain to make cross-origin requests to the application. This enables:
- Cross-site request forgery from any website
- Credential theft if cookies are sent with requests
- Data exfiltration from authenticated sessions
- Complete bypass of same-origin policy protections

**Institutional Impact**: **BLOCKER** — Any attacker-controlled website can interact with your Ruflo instance as if it were the legitimate frontend.

**Remediation**:
```nginx
# Replace with explicit origin allowlist
set $cors_origin "";
if ($http_origin ~* "^https://(app\.yourcompany\.com|admin\.yourcompany\.com)$") {
    set $cors_origin $http_origin;
}
add_header Access-Control-Allow-Origin $cors_origin always;
add_header Vary "Origin" always;
```

### C2. CSRF Protection Disabled (Wildcard Trusted Origins)

**File**: `ruflo/src/ruvocal/svelte.config.js:40`
```javascript
csrf: {
    trustedOrigins: ["*"],  // <-- DISABLES ALL CSRF PROTECTION
}
```
**Risk**: SvelteKit's built-in CSRF protection is completely bypassed. Any website can submit forms/POST requests to the application as the authenticated user. The comment says "handled in hooks.server.ts" but wildcard negates the framework protection entirely.

**Institutional Impact**: **BLOCKER** — Combined with C1, this means any website can perform actions on behalf of authenticated users.

**Remediation**:
1. Remove the wildcard and list specific trusted origins
2. Verify that `hooks.server.ts` actually implements proper CSRF checking
3. Add CSRF tokens to all state-changing forms

---

## HIGH Issues

### H1. SSL/TLS Verification Disabled in RuVector Database Connections

**Files** (7 instances):
- `v3/@claude-flow/cli/src/commands/ruvector/migrate.ts`
- `v3/@claude-flow/cli/src/commands/ruvector/init.ts`
- `v3/@claude-flow/cli/src/commands/ruvector/optimize.ts`
- `v3/@claude-flow/cli/src/commands/ruvector/backup.ts`
- `v3/@claude-flow/cli/src/commands/ruvector/status.ts`
- `v3/@claude-flow/cli/src/commands/ruvector/benchmark.ts`
- `v3/@claude-flow/plugins/src/integrations/ruvector/ruvector-bridge.ts`

```typescript
ssl: config.ssl ? { rejectUnauthorized: false } : false
```
**Risk**: Man-in-the-middle attacks on database connections. An attacker on the network can intercept, read, and modify all data flowing between the application and PostgreSQL/RuVector, including:
- User conversations
- Authentication tokens
- Agent memory contents
- Stored embeddings and patterns

**Remediation**: Set `rejectUnauthorized: true` (default). For self-signed certs in dev, use explicit CA configuration.

### H2. subprocess shell=True in Python Components

**Files**: `v2/examples/ml_foundation/foundation_agent_enhanced.py`, `v2/benchmark/swe-bench/run_benchmark_matrix.py`
**Risk**: Command injection if any part of the command string comes from user input or external data.

**Remediation**: Use `subprocess.run(cmd_list, shell=False)` with argument lists.

### H3. Insecure Cookie Configuration Flag

**File**: `ruflo/src/ruvocal/src/lib/server/auth.ts:62,67`
```typescript
.default(dev || config.ALLOW_INSECURE_COOKIES === "true" ? "lax" : "none")
.default(!(dev || config.ALLOW_INSECURE_COOKIES === "true"))
```
**Risk**: If `ALLOW_INSECURE_COOKIES=true` is set in production (currently `false` in `.env` but the flag exists), session cookies become:
- `sameSite: "lax"` instead of `"none"` (with Secure)
- `secure: false` — sent over HTTP, vulnerable to interception

**Remediation**: Remove the `ALLOW_INSECURE_COOKIES` flag entirely. Force `secure: true` and appropriate `sameSite` in production.

### H4. Empty/Missing Security-Critical Environment Variables

**File**: `ruflo/src/ruvocal/.env:37,172,188`
```
OPENID_CLIENT_SECRET=        # Empty
ADMIN_API_SECRET=# secret... # Comment, no value
PARQUET_EXPORT_SECRET=#...   # Comment, no value
```
**Risk**: If the application defaults to empty string instead of rejecting missing secrets at startup, authentication and admin APIs may be accessible without proper credentials.

**Remediation**: Add startup validation that rejects empty values for security-critical vars.

---

## MEDIUM Issues

### M1. Debug Mode Hardcoded in Flask Example
**File**: `v2/examples/flask-api-sparc/src/app.py:27` — `app.run(debug=True)`
If copied to production, exposes interactive debugger and stack traces.

### M2. Chat Data Sent to External LLM APIs
The ruvocal chat UI sends all user messages to configured `OPENAI_BASE_URL` endpoint. For institutional use:
- Conversations may contain proprietary information
- External API providers may retain/train on data
- No client-side data classification or DLP

**Fix**: Use self-hosted LLM endpoints, implement content filtering, add data classification labels.

### M3. MCP Server Tool Execution Without Sandboxing
MCP tools can execute operations on behalf of users. The `MCP_SERVERS` config accepts arbitrary server URLs.
**Fix**: Allowlist MCP servers, implement tool permission boundaries per user role.

### M4. Plugin System with Broad Permissions
The IPFS-distributed plugin registry (`@claude-flow/plugins`) allows installing plugins with permissions like `memory`, `filesystem`, `network`. Malicious plugins could:
- Access stored conversation data
- Exfiltrate agent memory
- Make network requests

**Fix**: Implement plugin sandboxing, require signed plugins for institutional deployment, disable IPFS plugin installation.

### M5. Agent Spawn Without Resource Limits
Agents can spawn up to 8 concurrent workers with access to filesystem, network, and memory. No per-agent resource quotas.
**Fix**: Implement resource limits (CPU, memory, network, disk) per agent, add agent audit logging.

---

## LOW Issues

### L1. Test Files Contain Mock API Key Patterns
Various test files contain `sk-abc123...` style mock keys. While not real, they establish patterns that could mask real credential leaks in code review.

### L2. PostHog/Plausible Analytics Configuration
`PUBLIC_GOOGLE_ANALYTICS_ID`, `PUBLIC_PLAUSIBLE_SCRIPT_URL` available — if enabled, tracks user behavior on institutional platform.

### L3. ALLOW_IFRAME=true by Default
Allows embedding the app in iframes. Combined with CORS issues, increases clickjacking risk.
**Fix**: Set `frame-ancestors` to specific origins only.

---

## Positive Security Practices Found

1. **@claude-flow/security module** with input validation (Zod), path traversal prevention, command injection protection
2. **OpenID Connect authentication** with proper OIDC client library
3. **Return path sanitization** (`sanitizeReturnPath` in auth.ts — blocks `//` and non-`/` prefixed paths)
4. **Rate limiting framework** available via `USAGE_LIMITS` config
5. **Dependabot enabled** for automated dependency updates
6. **CI/CD verification pipeline** with security checks
7. **TypeScript strict mode** reducing type-confusion bugs
8. **Secret pattern detection** in hooks workers (detects leaked keys)
9. **.env / .env.local separation** — sensitive values in gitignored .env.local

---

## Institutional Deployment Checklist

| Requirement | Status | Blocker? |
|---|---|---|
| CORS properly configured | NOT MET | YES |
| CSRF protection active | NOT MET | YES |
| TLS verification on DB connections | NOT MET | YES |
| Self-hosted LLM endpoints | CONFIGURABLE | No (config needed) |
| Plugin sandboxing | NOT MET | YES (if plugins used) |
| Agent resource limits | NOT MET | No |
| MCP server allowlisting | NOT MET | YES |
| Secure cookie defaults | PARTIAL | No |
| Startup secret validation | NOT MET | No |
| Data classification/DLP | NOT MET | YES (regulated) |
| Audit logging | NOT MET | YES (SOC2) |
| User data export | PARTIAL (ENABLE_DATA_EXPORT=true) | No |
