export async function auditLiveHttpHeaders(url) {
    const res = await fetch(url, {
        method: 'GET',
        redirect: 'follow',
        headers: { 'User-Agent': 'Hexora-Security-Auditor/2.0' },
    });
    const getH = (k) => res.headers.get(k) || '';
    const csp = getH('content-security-policy');
    const hsts = getH('strict-transport-security');
    const xfo = getH('x-frame-options');
    const xcto = getH('x-content-type-options');
    const referrer = getH('referrer-policy');
    const acao = getH('access-control-allow-origin');
    const acac = getH('access-control-allow-credentials');
    const server = getH('server');
    const poweredBy = getH('x-powered-by');
    const setCookie = getH('set-cookie');
    const findings = [];
    if (!url.startsWith('https://')) {
        findings.push({
            id: 'HEX-WEB-TLS',
            severity: 'HIGH',
            headerOrSurface: 'HTTPS',
            issue: 'Target URL does not use HTTPS.',
            remediation: 'Enforce HTTPS with TLS 1.2+ and redirect all HTTP traffic.',
        });
    }
    if (!hsts && url.startsWith('https://')) {
        findings.push({
            id: 'HEX-WEB-HSTS',
            severity: 'MEDIUM',
            headerOrSurface: 'Strict-Transport-Security',
            issue: 'Missing HSTS header.',
            remediation: 'Add Strict-Transport-Security: max-age=31536000; includeSubDomains',
        });
    }
    if (!csp) {
        findings.push({
            id: 'HEX-WEB-CSP',
            severity: 'HIGH',
            headerOrSurface: 'Content-Security-Policy',
            issue: 'Missing Content-Security-Policy header (increases XSS impact).',
            remediation: "Set CSP with default-src 'self' and avoid unsafe-inline/unsafe-eval.",
        });
    }
    else {
        if (csp.includes("'unsafe-eval'")) {
            findings.push({
                id: 'HEX-WEB-CSP-EVAL',
                severity: 'MEDIUM',
                headerOrSurface: 'Content-Security-Policy',
                issue: "CSP allows 'unsafe-eval'.",
                remediation: "Remove 'unsafe-eval' from script-src.",
            });
        }
        if (csp.includes("'unsafe-inline'") && csp.includes('script-src')) {
            findings.push({
                id: 'HEX-WEB-CSP-INLINE',
                severity: 'MEDIUM',
                headerOrSurface: 'Content-Security-Policy',
                issue: "CSP script-src allows 'unsafe-inline'.",
                remediation: 'Use nonces or hashes instead of unsafe-inline.',
            });
        }
    }
    if (!xfo && !csp.toLowerCase().includes('frame-ancestors')) {
        findings.push({
            id: 'HEX-WEB-CLICKJACK',
            severity: 'MEDIUM',
            headerOrSurface: 'X-Frame-Options / frame-ancestors',
            issue: 'Missing clickjacking protection (X-Frame-Options or CSP frame-ancestors).',
            remediation: "Set X-Frame-Options: DENY or CSP frame-ancestors 'none'.",
        });
    }
    if (xcto.toLowerCase() !== 'nosniff') {
        findings.push({
            id: 'HEX-WEB-NOSNIFF',
            severity: 'LOW',
            headerOrSurface: 'X-Content-Type-Options',
            issue: 'Missing X-Content-Type-Options: nosniff.',
            remediation: 'Add X-Content-Type-Options: nosniff.',
        });
    }
    if (!referrer) {
        findings.push({
            id: 'HEX-WEB-REF',
            severity: 'LOW',
            headerOrSurface: 'Referrer-Policy',
            issue: 'Missing Referrer-Policy header.',
            remediation: 'Add Referrer-Policy: strict-origin-when-cross-origin or no-referrer.',
        });
    }
    if (acao === '*' && acac.toLowerCase() === 'true') {
        findings.push({
            id: 'HEX-WEB-CORS',
            severity: 'CRITICAL',
            headerOrSurface: 'CORS',
            issue: 'Wildcard Access-Control-Allow-Origin: * combined with Allow-Credentials: true.',
            remediation: 'Restrict Access-Control-Allow-Origin to an explicit allowlist.',
        });
    }
    if (poweredBy) {
        findings.push({
            id: 'HEX-WEB-FINGERPRINT',
            severity: 'INFO',
            headerOrSurface: 'X-Powered-By',
            issue: `Server exposes technology stack via X-Powered-By: ${poweredBy}.`,
            remediation: 'Disable X-Powered-By header in framework/proxy config.',
        });
    }
    if (setCookie) {
        const lowerC = setCookie.toLowerCase();
        if (!lowerC.includes('httponly') || !lowerC.includes('secure')) {
            findings.push({
                id: 'HEX-WEB-COOKIE',
                severity: 'MEDIUM',
                headerOrSurface: 'Set-Cookie',
                issue: 'Cookie set without HttpOnly and/or Secure flags.',
                remediation: 'Ensure session cookies include HttpOnly; Secure; SameSite=Lax.',
            });
        }
    }
    const weights = { CRITICAL: 25, HIGH: 15, MEDIUM: 10, LOW: 5, INFO: 1 };
    const penalty = findings.reduce((acc, f) => acc + weights[f.severity], 0);
    return {
        url,
        status: res.status,
        score: Math.max(0, 100 - penalty),
        headers: {
            csp: csp || 'missing',
            hsts: hsts || 'missing',
            xFrameOptions: xfo || 'missing',
            xContentTypeOptions: xcto || 'missing',
            referrerPolicy: referrer || 'missing',
            corsOrigin: acao || 'none',
            server: server || 'hidden',
        },
        findings,
    };
}
const SENSITIVE_PATHS = [
    { path: '/.env', sig: /(?:DB_PASSWORD|SECRET|API_KEY|APP_KEY|OPENAI_API_KEY)=/i, risk: 'CRITICAL' },
    { path: '/.git/HEAD', sig: /^ref:\s+refs\/heads\//m, risk: 'CRITICAL' },
    { path: '/.git/config', sig: /\[core\]/i, risk: 'HIGH' },
    { path: '/swagger.json', sig: /"swagger"|"openapi"/i, risk: 'MEDIUM' },
    { path: '/openapi.json', sig: /"openapi"/i, risk: 'MEDIUM' },
    { path: '/actuator/env', sig: /propertySources/i, risk: 'CRITICAL' },
    { path: '/.well-known/security.txt', sig: /Contact:/i, risk: 'INFO' },
];
export async function probeExposedPaths(baseUrl) {
    const origin = baseUrl.replace(/\/$/, '');
    const results = await Promise.all(SENSITIVE_PATHS.map(async (item) => {
        try {
            const res = await fetch(`${origin}${item.path}`, {
                redirect: 'manual',
                headers: { 'User-Agent': 'Hexora-Security-Auditor/2.0' },
            });
            if (res.status !== 200) {
                return { path: item.path, status: res.status, risk: item.risk, evidenceMatched: false };
            }
            const text = (await res.text()).slice(0, 4096);
            const matched = item.sig.test(text);
            return { path: item.path, status: res.status, risk: item.risk, evidenceMatched: matched };
        }
        catch {
            return { path: item.path, status: 0, risk: item.risk, evidenceMatched: false };
        }
    }));
    const securityTxt = results.find((r) => r.path === '/.well-known/security.txt');
    const exposed = results.filter((r) => r.path !== '/.well-known/security.txt' && r.evidenceMatched);
    return {
        baseUrl: origin,
        exposed,
        securityTxtPresent: Boolean(securityTxt?.evidenceMatched),
    };
}
//# sourceMappingURL=liveWebScanner.js.map