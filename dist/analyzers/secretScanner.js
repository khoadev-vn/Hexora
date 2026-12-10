import fs from 'node:fs';
import path from 'node:path';
const SECRET_SIGNATURES = [
    { ruleId: 'HEX-SEC-AWS', type: 'AWS Access Key ID', severity: 'CRITICAL', regex: /\bAKIA[0-9A-Z]{16}\b/g },
    { ruleId: 'HEX-SEC-GH', type: 'GitHub Personal Access Token', severity: 'CRITICAL', regex: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}\b/g },
    { ruleId: 'HEX-SEC-OAI', type: 'OpenAI / Anthropic API Key', severity: 'CRITICAL', regex: /\bsk-(?:proj-|ant-)?[A-Za-z0-9_-]{24,}\b/g },
    { ruleId: 'HEX-SEC-STRIPE', type: 'Stripe Live Secret Key', severity: 'CRITICAL', regex: /\bsk_live_[0-9a-zA-Z]{20,}\b/g },
    { ruleId: 'HEX-SEC-SLACK', type: 'Slack Bot/User Token', severity: 'HIGH', regex: /\bxox[baprs]-[0-9A-Za-z-]{16,}\b/g },
    { ruleId: 'HEX-SEC-PEM', type: 'Private Key Material (PEM)', severity: 'CRITICAL', regex: /-----BEGIN (?:RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----/g },
    { ruleId: 'HEX-SEC-DB', type: 'Database URI with Credentials', severity: 'HIGH', regex: /\b(?:postgres|postgresql|mysql|mongodb(?:\+srv)?|redis):\/\/[^:\s"']+:[^@\s"']+@[^\s"']+/gi },
];
const ENTROPY_ASSIGN_REGEX = /\b[A-Za-z0-9_]*(?:api[_-]?key|secret|token|password|passwd|private[_-]?key|access[_-]?key)[A-Za-z0-9_]*\b\s*[:=]\s*['"]([A-Za-z0-9+/=_-]{16,})['"]/gi;
const IGNORE_DIRS = new Set(['node_modules', '.git', 'dist', 'build', '.next', 'coverage', '.hexora-results']);
export function shannonEntropy(str) {
    if (!str)
        return 0;
    const counts = new Map();
    for (const ch of str)
        counts.set(ch, (counts.get(ch) ?? 0) + 1);
    let entropy = 0;
    for (const c of counts.values()) {
        const p = c / str.length;
        entropy -= p * Math.log2(p);
    }
    return Number(entropy.toFixed(2));
}
function redactSecret(val) {
    if (val.length <= 10)
        return '***REDACTED***';
    return `${val.slice(0, 4)}...${val.slice(-4)}`;
}
function isPlaceholder(val) {
    const lower = val.toLowerCase();
    return (lower.includes('example') ||
        lower.includes('placeholder') ||
        lower.includes('your_') ||
        lower.includes('changeme') ||
        lower.includes('dummy') ||
        lower.includes('xxxx') ||
        /^0+$/.test(lower));
}
export function scanSecretsInContent(filePath, content) {
    const findings = [];
    const lines = content.split(/\r?\n/);
    for (let i = 0; i < lines.length; i++) {
        const line = lines[i];
        const lineNum = i + 1;
        for (const sig of SECRET_SIGNATURES) {
            sig.regex.lastIndex = 0;
            const m = sig.regex.exec(line);
            if (m && !isPlaceholder(m[0])) {
                findings.push({
                    id: `${sig.ruleId}-${lineNum}`,
                    ruleId: sig.ruleId,
                    type: sig.type,
                    severity: sig.severity,
                    filePath,
                    line: lineNum,
                    entropy: shannonEntropy(m[0]),
                    redactedMatch: redactSecret(m[0]),
                    remediation: 'Rotate this credential immediately and move it to environment variables / secret manager.',
                });
            }
        }
        ENTROPY_ASSIGN_REGEX.lastIndex = 0;
        let em;
        while ((em = ENTROPY_ASSIGN_REGEX.exec(line)) !== null) {
            const candidate = em[1];
            const ent = shannonEntropy(candidate);
            if (ent >= 4.2 && !isPlaceholder(candidate)) {
                findings.push({
                    id: `HEX-SEC-ENTROPY-${lineNum}`,
                    ruleId: 'HEX-SEC-ENTROPY',
                    type: 'High-Entropy Secret Assignment',
                    severity: 'HIGH',
                    filePath,
                    line: lineNum,
                    entropy: ent,
                    redactedMatch: redactSecret(candidate),
                    remediation: 'Remove hardcoded secret literal; inject via process.env or secrets vault.',
                });
            }
        }
    }
    return findings;
}
export function scanDirectoryForSecrets(targetDir) {
    const root = path.resolve(targetDir);
    const findings = [];
    let scannedFiles = 0;
    const walk = (dir) => {
        for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
            if (IGNORE_DIRS.has(entry.name))
                continue;
            const full = path.join(dir, entry.name);
            if (entry.isDirectory()) {
                walk(full);
            }
            else if (entry.isFile()) {
                const stat = fs.statSync(full);
                if (stat.size > 512 * 1024)
                    continue;
                const ext = path.extname(entry.name).toLowerCase();
                if (['.png', '.jpg', '.jpeg', '.gif', '.webp', '.pdf', '.zip', '.woff2', '.ico', '.lock'].includes(ext))
                    continue;
                try {
                    const content = fs.readFileSync(full, 'utf8');
                    scannedFiles++;
                    const rel = path.relative(root, full).replace(/\\/g, '/');
                    findings.push(...scanSecretsInContent(rel, content));
                }
                catch {
                    // skip unreadable binary files
                }
            }
        }
    };
    walk(root);
    return { scannedFiles, findings };
}
//# sourceMappingURL=secretScanner.js.map