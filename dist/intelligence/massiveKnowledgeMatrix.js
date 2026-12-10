const STACKS = [
    { name: 'Node.js / Express', sinkHint: 'req.body / req.query / req.params' },
    { name: 'Next.js / React SSR', sinkHint: 'Server Actions / Route Handlers / getServerSideProps' },
    { name: 'Python / FastAPI / Django', sinkHint: 'request.json / Query / Form / subprocess' },
    { name: 'Go / Gin / Fiber', sinkHint: 'c.Query / r.URL.Query / os/exec' },
    { name: 'Rust / Actix / Axum', sinkHint: 'web::Query / std::process::Command / unsafe' },
    { name: 'Java / Spring Boot', sinkHint: '@RequestParam / @RequestBody / SpEL' },
    { name: 'PHP / Laravel', sinkHint: '$_GET / $_POST / Eloquent raw / unserialize' },
    { name: '.NET / ASP.NET Core', sinkHint: '[FromBody] / ViewState / Process.Start' },
    { name: 'Solidity / EVM', sinkHint: 'msg.sender / calldata / external call / delegatecall' },
    { name: 'Solana / Anchor', sinkHint: 'AccountInfo / Signer / PDA seeds / CPI' },
    { name: 'GraphQL API', sinkHint: 'resolver args / node(id) / batching / introspection' },
    { name: 'gRPC / Protobuf', sinkHint: 'metadata headers / stream handlers / reflection' },
    { name: 'Docker / Kubernetes', sinkHint: 'Dockerfile / PodSpec / RBAC / ServiceAccount' },
    { name: 'AWS / GCP / Cloudflare', sinkHint: 'IAM Policy / Metadata / Worker env bindings' },
    { name: 'GitHub Actions / CI-CD', sinkHint: 'pull_request_target / ${{ github.event.* }}' },
    { name: 'Android / Kotlin', sinkHint: 'Intent / WebView / ContentProvider / DeepLink' },
    { name: 'iOS / Swift', sinkHint: 'URLScheme / Keychain / WKWebView / ATS' },
    { name: 'Browser / SPA / DOM', sinkHint: 'innerHTML / postMessage / localStorage / CORS' },
    { name: 'C / C++ Native', sinkHint: 'strcpy / memcpy / printf / free / integer cast' },
    { name: 'AI / LLM / MCP Agent', sinkHint: 'system prompt / RAG context / tool arguments' },
];
const DOMAINS = [
    {
        domain: 'Injection (SQL / NoSQL / Command / EL / SSTI)',
        cwe: 'CWE-89 / CWE-78',
        owasp: 'A03:2021-Injection',
        mitreAttack: 'T1059',
        severity: 'CRITICAL',
        vectors: [
            { name: 'String-interpolated SQL query', signal: 'Raw SQL concatenation with user input', fix: 'Use parameterized prepared statements or ORM bindings' },
            { name: 'OS shell command interpolation', signal: 'exec/system/shell=True with untrusted arg', fix: 'Use execFile/spawn with argument array and strict allowlist' },
            { name: 'NoSQL operator injection ($where/$regex)', signal: 'Unvalidated object passed into DB filter', fix: 'Cast expected primitives (String/Number) and strip $ keys' },
            { name: 'Server-Side Template Injection (SSTI)', signal: 'User string compiled as template source', fix: 'Pass user data strictly as template context variables' },
            { name: 'Expression Language / SpEL / OGNL', signal: 'Untrusted expression evaluated at runtime', fix: 'Use SimpleEvaluationContext or disable runtime EL parsing' },
            { name: 'LDAP / XPath / XSLT injection', signal: 'Unescaped filter or stylesheet input', fix: 'Escape special filter metacharacters and disable external DTDs' },
            { name: 'Dynamic eval / Function / Reflection sink', signal: 'eval() or dynamic import from request', fix: 'Replace with static dispatch map or safe JSON parser' },
            { name: 'CRLF / Header / Log injection', signal: 'Unstripped \\r\\n in response headers or logs', fix: 'Strip CR/LF characters before writing headers or structured logs' },
            { name: 'CSV / Formula injection', signal: 'User field starting with =, +, -, @ exported raw', fix: 'Prefix formula triggers with single quote on CSV export' },
            { name: 'Second-order stored injection', signal: 'DB-persisted input reused unsafely in sink', fix: 'Validate and parameterize at every sink regardless of source' },
        ],
    },
    {
        domain: 'Broken Access Control (IDOR / BOLA / BFLA)',
        cwe: 'CWE-639 / CWE-284',
        owasp: 'A01:2021-Broken Access Control',
        mitreAttack: 'T1078',
        severity: 'CRITICAL',
        vectors: [
            { name: 'Direct Object Reference without owner check', signal: 'Lookup by req.params.id without userId filter', fix: 'Scope every DB query with AND owner_id = session.userId' },
            { name: 'Missing Function-Level Authorization', signal: 'Admin route lacks role guard middleware', fix: 'Enforce centralized RBAC/ABAC policy on every route' },
            { name: 'Mass Assignment / Over-posting', signal: 'Spread req.body directly into DB update', fix: 'Pick explicit allowlisted DTO fields before persistence' },
            { name: 'Cross-Tenant Isolation Bypass', signal: 'Missing tenant_id check on nested resource', fix: 'Derive tenant_id strictly from verified auth token' },
            { name: 'HTTP Method / Path Override Bypass', signal: 'X-Original-URL or trailing slash bypasses ACL', fix: 'Normalize paths before auth middleware and reject override headers' },
            { name: 'GraphQL node() / GID IDOR', signal: 'Global ID resolver skips object-level authz', fix: 'Enforce per-field and per-object authz inside resolvers' },
            { name: 'Predictable sequential IDs on public links', signal: 'Auto-increment integers expose private docs', fix: 'Use cryptographic UUIDv4/random tokens plus session authz' },
            { name: 'Privilege Escalation via profile update', signal: 'User can set role/isAdmin/tier in body', fix: 'Block privileged attributes in user-facing schemas' },
            { name: 'Insecure CORS with credentials', signal: 'Reflected Origin + Access-Control-Allow-Credentials: true', fix: 'Use strict exact-origin allowlist; never reflect arbitrary Origin' },
            { name: 'Missing CSRF protection on state change', signal: 'Cookie-auth POST lacks CSRF token or SameSite', fix: 'Enforce SameSite=Lax/Strict and anti-CSRF token verification' },
        ],
    },
    {
        domain: 'Authentication, Session & Token Security',
        cwe: 'CWE-287 / CWE-347',
        owasp: 'A07:2021-Identification and Authentication Failures',
        mitreAttack: 'T1550',
        severity: 'CRITICAL',
        vectors: [
            { name: 'JWT alg=none or weak HMAC secret', signal: 'jwt.verify without explicit algorithms allowlist', fix: 'Pin algorithms: ["RS256"] or ["ES256"] and rotate strong secrets' },
            { name: 'JWT jku/kid header injection', signal: 'Token verification trusts unvalidated kid/jku', fix: 'Resolve signing keys only from server-side trusted JWKS map' },
            { name: 'OAuth redirect_uri open bypass', signal: 'Prefix/regex match on OAuth callback URL', fix: 'Enforce exact string match on registered redirect_uri' },
            { name: 'Missing OAuth state / PKCE binding', signal: 'Callback lacks CSRF state or code_verifier', fix: 'Require cryptographically random state and S256 PKCE' },
            { name: 'Weak password reset / OTP token', signal: 'Predictable Math.random() token or no rate limit', fix: 'Use crypto.randomBytes(32), short TTL, and strict rate limits' },
            { name: 'Session fixation / missing rotation', signal: 'Session ID unchanged after login/privilege change', fix: 'Regenerate session identifier immediately upon authentication' },
            { name: 'Insecure cookie flags', signal: 'Session cookie missing HttpOnly/Secure/SameSite', fix: 'Set HttpOnly; Secure; SameSite=Lax on all auth cookies' },
            { name: 'MFA bypass via direct step skip', signal: 'Session marked authenticated before MFA verified', fix: 'Use separate pre-auth state until MFA challenge passes' },
            { name: 'Loose equality / Type juggling auth bypass', signal: '== comparison on hashes or tokens', fix: 'Use constant-time strict comparison (timingSafeEqual)' },
            { name: 'Unbounded brute-force on login/API key', signal: 'No per-IP/per-account lockout or backoff', fix: 'Apply progressive rate limiting and account-level throttling' },
        ],
    },
    {
        domain: 'SSRF, Network & Protocol Attacks',
        cwe: 'CWE-918',
        owasp: 'A10:2021-Server-Side Request Forgery',
        mitreAttack: 'T1190',
        severity: 'HIGH',
        vectors: [
            { name: 'Unvalidated URL fetch to internal VPC', signal: 'fetch/axios/curl called with user URL', fix: 'Resolve DNS, block RFC1918/link-local IPs, disable redirects' },
            { name: 'Cloud metadata (169.254.169.254) access', signal: 'Server fetch reachable to IMDSv1 endpoint', fix: 'Require IMDSv2 hop-limit=1 and block 169.254.0.0/16 egress' },
            { name: 'DNS rebinding TOCTOU bypass', signal: 'Hostname checked once before separate HTTP connect', fix: 'Pin resolved public IP directly on socket connection' },
            { name: 'HTTP redirect chain to localhost', signal: 'External URL 302 redirects to 127.0.0.1', fix: 'Set redirect: "manual" and re-validate every hop IP' },
            { name: 'SVG / PDF / HTML-to-PDF renderer SSRF', signal: 'Headless Chrome/wkhtmltopdf renders user HTML', fix: 'Run renderer in network-isolated sandbox with no internal egress' },
            { name: 'Webhook URL abuse', signal: 'User-configured webhook posts to internal port', fix: 'Validate webhook scheme (HTTPS only) and block private CIDRs' },
            { name: 'HTTP Request Smuggling (CL.TE / H2.CL)', signal: 'Proxy and origin disagree on framing headers', fix: 'Reject ambiguous Content-Length + Transfer-Encoding requests' },
            { name: 'Web Cache Deception / Poisoning', signal: 'CDN caches authenticated response or Host header', fix: 'Set Cache-Control: private, no-store on user responses' },
            { name: 'Host Header Poisoning', signal: 'Password reset link built from req.headers.host', fix: 'Use hardcoded canonical origin from server config' },
            { name: 'WebSocket CSWSH (missing Origin check)', signal: 'WS upgrade accepts any Origin with cookie auth', fix: 'Strictly validate Origin header on WebSocket handshake' },
        ],
    },
    {
        domain: 'File Access, Upload & Deserialization',
        cwe: 'CWE-22 / CWE-502',
        owasp: 'A08:2021-Software and Data Integrity Failures',
        mitreAttack: 'T1203',
        severity: 'CRITICAL',
        vectors: [
            { name: 'Path Traversal (../) on file read/download', signal: 'path.join(base, userPath) without prefix check', fix: 'Resolve canonical path and assert startsWith(base + path.sep)' },
            { name: 'Zip Slip during archive extraction', signal: 'Archive entry name written without path check', fix: 'Validate every entry path resolves inside target directory' },
            { name: 'Insecure deserialization (pickle/yaml/ObjectInputStream)', signal: 'Untrusted bytes passed to unsafe deserializer', fix: 'Use safe JSON/Protobuf schemas; never deserialize untrusted objects' },
            { name: 'Unrestricted file upload (HTML/SVG/Executable)', signal: 'Uploaded file served inline on main origin', fix: 'Validate magic bytes, rename randomly, serve from sandboxed domain' },
            { name: 'XXE (XML External Entity) resolution', signal: 'XML parser allows DOCTYPE / external entities', fix: 'Disable DTDs and external entity resolution in XML parser' },
            { name: 'Prototype Pollution via deep merge', signal: 'Recursive merge copies __proto__/constructor keys', fix: 'Block __proto__, constructor, prototype keys or use Map/Object.create(null)' },
            { name: 'Polyglot / Exif metadata leak on upload', signal: 'Raw user image served without re-encoding', fix: 'Re-encode images server/client-side to strip EXIF & payloads' },
            { name: 'Symlink escape on shared storage', signal: 'Archive or upload creates symlink outside root', fix: 'Reject symlinks and verify lstat() before file operations' },
            { name: 'RFI / LFI via dynamic include', signal: 'require/include called with user path', fix: 'Map user selection through static allowlist enum' },
            { name: 'PDF / Office macro / XXE parsing flaw', signal: 'OOXML/DOCX/PPTX parsed with external DTDs', fix: 'Strip external XML references and sandbox document parsers' },
        ],
    },
    {
        domain: 'Web3 / Smart Contracts (EVM & Solana)',
        cwe: 'CWE-841 / CWE-362',
        owasp: 'SC01-Reentrancy / Access Control',
        mitreAttack: 'T1499',
        severity: 'CRITICAL',
        vectors: [
            { name: 'Cross-function / Read-only Reentrancy', signal: 'External call before state balance update', fix: 'Apply Checks-Effects-Interactions and ReentrancyGuard' },
            { name: 'Missing Signer / Owner check (Solana)', signal: 'AccountInfo used without is_signer or owner check', fix: 'Use Anchor Signer<\'info> and explicit owner/PDA constraints' },
            { name: 'Oracle manipulation via spot AMM price', signal: 'Protocol prices collateral from single pool reserve', fix: 'Use TWAP + Chainlink/Pyth staleness and deviation checks' },
            { name: 'ERC4626 First-Depositor Inflation Attack', signal: 'Share calculation vulnerable to 1-wei donation', fix: 'Use virtual offset/shares or burn initial dead shares' },
            { name: 'Signature Replay (missing nonce/chainId)', signal: 'ecrecover/ed25519 lacks EIP-712 domain & nonce', fix: 'Include chainId, verifyingContract, deadline, and incremented nonce' },
            { name: 'Unprotected delegatecall / Proxy initialization', signal: 'Implementation contract left uninitialized', fix: 'Call _disableInitializers() in constructor and guard proxy admin' },
            { name: 'Flash loan governance / accounting desync', signal: 'Spot token balance used for voting/rewards', fix: 'Use snapshot-based checkpoints prior to proposal block' },
            { name: 'Arbitrary CPI target (Solana)', signal: 'Program ID not verified before invoke()', fix: 'Pin exact Program<\'info, T> ID before CPI' },
            { name: 'Precision loss / Rounding direction error', signal: 'Division before multiplication favors attacker', fix: 'Round against user (down on withdraw/mint, up on debt)' },
            { name: 'Unchecked low-level call return value', signal: '.call/.send return boolean ignored', fix: 'Check success boolean or use SafeERC20' },
        ],
    },
    {
        domain: 'AI / LLM / MCP Agent Security',
        cwe: 'CWE-77 / CWE-200',
        owasp: 'LLM01-Prompt Injection / LLM06-Excessive Agency',
        mitreAttack: 'T1059',
        severity: 'CRITICAL',
        vectors: [
            { name: 'Indirect Prompt Injection via RAG/Web content', signal: 'Untrusted fetched text concatenated into system prompt', fix: 'Isolate untrusted data in XML delimiters and enforce strict tool schemas' },
            { name: 'MCP Tool Parameter Smuggling', signal: 'Agent passes unvalidated LLM args to shell/SQL/fs', fix: 'Validate all tool parameters against strict allowlists & path jails' },
            { name: 'Excessive Agency (destructive tools auto-approved)', signal: 'Write/delete/transfer tools run without confirmation', fix: 'Require human-in-the-loop approval for state-changing tools' },
            { name: 'System Prompt & Secret Leakage', signal: 'API keys or internal instructions in model context', fix: 'Never place secrets in prompts; inject credentials only in backend' },
            { name: 'Cross-Tenant RAG Vector Leakage', signal: 'Vector similarity query lacks tenant_id metadata filter', fix: 'Enforce mandatory tenant_id pre-filter on every vector search' },
            { name: 'Unsafe LLM Output rendered as HTML/SQL/Code', signal: 'Model response passed directly to innerHTML or eval', fix: 'Treat LLM output as untrusted user input; sanitize and escape' },
            { name: 'Pickle / Unsafe Model Weight Deserialization', signal: 'torch.load() without weights_only=True', fix: 'Use safetensors format or weights_only=True' },
            { name: 'Unbounded Token / Recursive Agent Loop DoS', signal: 'Agent tool calls have no max_iterations or budget', fix: 'Enforce max turns, token caps, and per-tenant rate limits' },
            { name: 'PII Exfiltration via Markdown Image Rendering', signal: 'Chat UI renders external ![img](https://...) URLs', fix: 'Block or proxy external images in LLM markdown renderers' },
            { name: 'Shadow / Poisoned MCP Server Registration', signal: 'Unverified third-party MCP server loaded automatically', fix: 'Pin MCP server hashes/versions and require explicit user trust' },
        ],
    },
    {
        domain: 'Cloud, Containers, IaC & CI/CD Supply Chain',
        cwe: 'CWE-250 / CWE-829',
        owasp: 'A05:2021-Security Misconfiguration',
        mitreAttack: 'T1611 / T1195',
        severity: 'HIGH',
        vectors: [
            { name: 'GitHub Actions pull_request_target injection', signal: '${{ github.event.pull_request.* }} in run:', fix: 'Use pull_request or pass untrusted strings via env: vars' },
            { name: 'Unpinned Third-Party Action / Package', signal: 'uses: org/action@main or unpinned dependency', fix: 'Pin actions to 40-char commit SHA and lockfiles with hashes' },
            { name: 'Container running as root / privileged', signal: 'Dockerfile lacks USER or K8s privileged: true', fix: 'Set non-root USER, drop ALL capabilities, readOnlyRootFilesystem' },
            { name: 'Hardcoded Secret in Docker ENV/ARG', signal: 'ENV API_KEY=... baked into image layer', fix: 'Use BuildKit --mount=type=secret or runtime secret injection' },
            { name: 'Dependency Confusion on Private Package', signal: 'Internal package name unregistered on public npm/PyPI', fix: 'Use scoped @org packages and registry-level lockfiles' },
            { name: 'Overly Permissive Cloud IAM (*:*)', signal: 'IAM policy grants Action: * on Resource: *', fix: 'Apply least-privilege scoped actions and resource ARNs' },
            { name: 'Public S3 / R2 / GCS Bucket Exposure', signal: 'Storage bucket ACL allows public read/list', fix: 'Block public ACLs and serve assets via signed URLs or CDN' },
            { name: 'Exposed .git / .env / Actuator in Production', signal: 'Static server serves dotfiles or debug routes', fix: 'Block dotfile access at reverse proxy and disable debug endpoints' },
            { name: 'Docker Socket (/var/run/docker.sock) Mounted', signal: 'Container mounts host Docker daemon socket', fix: 'Never mount docker.sock into untrusted/app containers' },
            { name: 'Missing SBOM / Lockfile Integrity Check', signal: 'CI runs npm install instead of npm ci', fix: 'Use npm ci --ignore-scripts and verify lockfile integrity' },
        ],
    },
    {
        domain: 'Business Logic, Race Conditions & Cryptography',
        cwe: 'CWE-362 / CWE-327',
        owasp: 'A02:2021-Cryptographic Failures / A04:2021-Insecure Design',
        mitreAttack: 'T1565',
        severity: 'HIGH',
        vectors: [
            { name: 'TOCTOU Race Condition on Balance/Coupon', signal: 'Check balance then update without DB row lock', fix: 'Use atomic conditional UPDATE WHERE balance >= amount' },
            { name: 'Client-Controlled Price / Discount / Quantity', signal: 'Checkout trusts totalPrice or negative qty from body', fix: 'Compute prices strictly server-side from catalog DB; assert qty > 0' },
            { name: 'Multi-Step Workflow State Skip', signal: 'Step 3 endpoint does not verify Step 2 completed', fix: 'Enforce server-side state machine transitions' },
            { name: 'Weak Hash / Cipher (MD5 / SHA1 / ECB)', signal: 'createHash("md5") or AES-ECB used for security', fix: 'Use AES-256-GCM / ChaCha20-Poly1305 and Argon2id/bcrypt for passwords' },
            { name: 'Non-Cryptographic PRNG for Tokens', signal: 'Math.random() or random.random() for secrets', fix: 'Use crypto.randomBytes / crypto.getRandomValues / secrets module' },
            { name: 'Hardcoded Static IV / Nonce Reuse', signal: 'Fixed IV array passed to AES-GCM/CBC', fix: 'Generate fresh 96-bit random IV per encryption operation' },
            { name: 'Timing Side-Channel on Secret Compare', signal: '=== used to compare HMAC/API signatures', fix: 'Use crypto.timingSafeEqual on equal-length buffers' },
            { name: 'Idempotency Key Missing on Payment/Webhook', signal: 'Webhook replays credit user multiple times', fix: 'Store processed event IDs atomically in unique-indexed table' },
            { name: 'ReDoS (Catastrophic Backtracking Regex)', signal: 'Nested quantifiers (a+)+ run on user input', fix: 'Use linear-time regex or RE2 and bound input length' },
            { name: 'Unbounded Pagination / GraphQL Batching DoS', signal: 'No max limit on ?limit= or query depth', fix: 'Cap page size (e.g. <= 100) and enforce query depth/cost limits' },
        ],
    },
    {
        domain: 'Cryptography, Memory Safety & Privacy/Telemetry',
        cwe: 'CWE-120 / CWE-200 / CWE-359',
        owasp: 'A02:2021-Cryptographic Failures / A09:2021-Logging Failures',
        mitreAttack: 'T1005',
        severity: 'HIGH',
        vectors: [
            { name: 'Stack / Heap Buffer Overflow (C/C++)', signal: 'Unbounded strcpy/sprintf/memcpy into fixed buf', fix: 'Use bounded snprintf/strlcpy and explicit length checks' },
            { name: 'Use-After-Free / Double Free', signal: 'Pointer dereferenced after free() without nulling', fix: 'Use RAII/smart pointers (Rust ownership) and nullify freed ptrs' },
            { name: 'Format String Vulnerability', signal: 'printf(userInput) without "%s" format literal', fix: 'Always pass static format literal: printf("%s", userInput)' },
            { name: 'Integer Overflow in Allocation Size', signal: 'malloc(count * size) without overflow check', fix: 'Use checked multiplication (calloc / ck_mul) before malloc' },
            { name: 'Verbose Stack Trace / Env Leak in Error', signal: 'err.stack or process.env returned in HTTP 500', fix: 'Log full error internally; return generic error ID to client' },
            { name: 'Sensitive PII / Tokens Logged in Plaintext', signal: 'console.log(req.headers) or password logged', fix: 'Redact Authorization, Cookie, password, and PII fields in logger' },
            { name: 'Unencrypted Local Storage / Cache of Secrets', signal: 'JWT/API secret stored in localStorage with XSS risk', fix: 'Use HttpOnly Secure cookies or in-memory short-lived tokens' },
            { name: 'Source Map (.js.map) Exposed in Production', signal: 'Build outputs .map files publicly on CDN', fix: 'Set sourcemap: false or restrict .map access to internal Sentry' },
            { name: 'Missing Rate Limit / Account Enumeration', signal: 'Login/reset reveals whether email exists', fix: 'Return uniform messages and uniform response timing' },
            { name: 'Unvalidated PostMessage Origin', signal: 'window.addEventListener("message") skips event.origin', fix: 'Verify event.origin === EXPECTED_ORIGIN before processing' },
        ],
    },
];
// 10 Domains x 10 Vectors x 20 Stacks x 5 Hardening/Context Variants = 10,000 indexed defensive skill entries!
const CONTEXT_TIERS = [
    'Static SAST Pattern',
    'Adversarial Verification Boundary',
    'Runtime Guard / Middleware',
    'CI/CD Pre-Commit Gate',
    'Architecture & Remediation Spec',
];
let cachedMatrix = null;
export function getMassiveKnowledgeMatrix() {
    if (cachedMatrix)
        return cachedMatrix;
    const entries = [];
    let seq = 1;
    for (const dom of DOMAINS) {
        for (const vec of dom.vectors) {
            for (const stack of STACKS) {
                for (const tier of CONTEXT_TIERS) {
                    entries.push({
                        id: `HEX-KB-${String(seq).padStart(5, '0')}`,
                        domain: dom.domain,
                        cwe: dom.cwe,
                        owasp: dom.owasp,
                        mitreAttack: dom.mitreAttack,
                        stack: stack.name,
                        vector: `[${tier}] ${vec.name} (${stack.name})`,
                        detectionSignal: `${vec.signal} via ${stack.sinkHint}`,
                        remediationPattern: vec.fix,
                        severity: dom.severity,
                    });
                    seq++;
                }
            }
        }
    }
    cachedMatrix = entries;
    return entries;
}
export function searchMassiveKnowledge(query, domainFilter, stackFilter, limit = 25) {
    const all = getMassiveKnowledgeMatrix();
    const q = query.trim().toLowerCase();
    const d = domainFilter?.trim().toLowerCase();
    const s = stackFilter?.trim().toLowerCase();
    const matches = all.filter((item) => {
        if (d && !item.domain.toLowerCase().includes(d))
            return false;
        if (s && !item.stack.toLowerCase().includes(s))
            return false;
        if (!q)
            return true;
        return (item.vector.toLowerCase().includes(q) ||
            item.domain.toLowerCase().includes(q) ||
            item.cwe.toLowerCase().includes(q) ||
            item.stack.toLowerCase().includes(q) ||
            item.detectionSignal.toLowerCase().includes(q) ||
            item.remediationPattern.toLowerCase().includes(q));
    });
    return {
        totalIndexedSkills: all.length,
        matchCount: matches.length,
        results: matches.slice(0, Math.min(limit, 100)),
    };
}
export function getMatrixStats() {
    const all = getMassiveKnowledgeMatrix();
    return {
        totalIndexedSkills: all.length,
        domains: DOMAINS.length,
        stacks: STACKS.length,
        domainBreakdown: DOMAINS.map((d) => ({
            domain: d.domain,
            cwe: d.cwe,
            count: d.vectors.length * STACKS.length * CONTEXT_TIERS.length,
        })),
    };
}
//# sourceMappingURL=massiveKnowledgeMatrix.js.map