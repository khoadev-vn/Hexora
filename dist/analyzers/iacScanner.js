import fs from 'node:fs';
import path from 'node:path';
const IGNORE_DIRS = new Set(['node_modules', '.git', 'dist', 'build', '.next', 'coverage']);
function scanDockerfile(relPath, content) {
    const out = [];
    const lines = content.split(/\r?\n/);
    let hasUserInstruction = false;
    lines.forEach((line, idx) => {
        const trimmed = line.trim();
        if (!trimmed || trimmed.startsWith('#'))
            return;
        if (/^USER\s+(?!root\b)/i.test(trimmed))
            hasUserInstruction = true;
        if (/^FROM\s+\S+:latest\b/i.test(trimmed)) {
            out.push({
                ruleId: 'HEX-IAC-DOC-001',
                platform: 'DOCKER',
                severity: 'MEDIUM',
                filePath: relPath,
                line: idx + 1,
                title: 'Unpinned :latest base image in Dockerfile',
                remediation: 'Pin an immutable version tag or SHA256 digest.',
            });
        }
        if (/^USER\s+root\b/i.test(trimmed)) {
            out.push({
                ruleId: 'HEX-IAC-DOC-002',
                platform: 'DOCKER',
                severity: 'HIGH',
                filePath: relPath,
                line: idx + 1,
                title: 'Container explicitly runs as root user',
                remediation: 'Switch to a non-root user via USER node / USER 10001.',
            });
        }
        if (/(?:curl|wget)[^|]*\|\s*(?:sh|bash)/i.test(trimmed)) {
            out.push({
                ruleId: 'HEX-IAC-DOC-003',
                platform: 'DOCKER',
                severity: 'HIGH',
                filePath: relPath,
                line: idx + 1,
                title: 'Remote script piped directly into shell (curl | bash)',
                remediation: 'Download script, verify SHA256 checksum, then execute.',
            });
        }
        if (/^(?:ENV|ARG)\s+\S*(?:PASSWORD|SECRET|TOKEN|KEY)\S*\s*=?\s*\S+/i.test(trimmed)) {
            out.push({
                ruleId: 'HEX-IAC-DOC-004',
                platform: 'DOCKER',
                severity: 'CRITICAL',
                filePath: relPath,
                line: idx + 1,
                title: 'Hardcoded secret in Dockerfile ENV/ARG (persists in image layers)',
                remediation: 'Use BuildKit --mount=type=secret or runtime env injection.',
            });
        }
    });
    if (!hasUserInstruction) {
        out.push({
            ruleId: 'HEX-IAC-DOC-005',
            platform: 'DOCKER',
            severity: 'MEDIUM',
            filePath: relPath,
            line: 1,
            title: 'Dockerfile missing non-root USER instruction',
            remediation: 'Add a non-root USER instruction before CMD/ENTRYPOINT.',
        });
    }
    return out;
}
function scanGitHubWorkflow(relPath, content) {
    const out = [];
    const lines = content.split(/\r?\n/);
    const hasPrTarget = /\bpull_request_target\b/.test(content);
    lines.forEach((line, idx) => {
        if (hasPrTarget && /\$\{\{\s*github\.event\.(?:pull_request\.title|pull_request\.body|issue\.title|comment\.body|head_commit\.message)/i.test(line)) {
            out.push({
                ruleId: 'HEX-IAC-GHA-001',
                platform: 'GITHUB_ACTIONS',
                severity: 'CRITICAL',
                filePath: relPath,
                line: idx + 1,
                title: 'GitHub Actions script injection via untrusted PR payload on pull_request_target',
                remediation: 'Pass untrusted values via env: variables instead of inline ${{ github.event.* }} interpolation.',
            });
        }
        if (/uses:\s*[^@\s]+@(?:main|master)\b/i.test(line)) {
            out.push({
                ruleId: 'HEX-IAC-GHA-002',
                platform: 'GITHUB_ACTIONS',
                severity: 'MEDIUM',
                filePath: relPath,
                line: idx + 1,
                title: 'Third-party GitHub Action pinned to mutable branch (@main/@master)',
                remediation: 'Pin actions to a full 40-char commit SHA.',
            });
        }
    });
    return out;
}
function scanKubernetesManifest(relPath, content) {
    const out = [];
    const lines = content.split(/\r?\n/);
    lines.forEach((line, idx) => {
        if (/privileged:\s*true/i.test(line)) {
            out.push({
                ruleId: 'HEX-IAC-K8S-001',
                platform: 'KUBERNETES',
                severity: 'CRITICAL',
                filePath: relPath,
                line: idx + 1,
                title: 'Privileged Kubernetes container enabled (host escape risk)',
                remediation: 'Set securityContext.privileged: false.',
            });
        }
        if (/hostNetwork:\s*true|hostPID:\s*true/i.test(line)) {
            out.push({
                ruleId: 'HEX-IAC-K8S-002',
                platform: 'KUBERNETES',
                severity: 'HIGH',
                filePath: relPath,
                line: idx + 1,
                title: 'Pod shares host network/PID namespace',
                remediation: 'Remove hostNetwork/hostPID unless strictly required by CNI/daemon.',
            });
        }
        if (/allowPrivilegeEscalation:\s*true/i.test(line)) {
            out.push({
                ruleId: 'HEX-IAC-K8S-003',
                platform: 'KUBERNETES',
                severity: 'HIGH',
                filePath: relPath,
                line: idx + 1,
                title: 'allowPrivilegeEscalation is true',
                remediation: 'Set allowPrivilegeEscalation: false and drop ALL capabilities.',
            });
        }
    });
    return out;
}
export function scanDirectoryForIac(targetDir) {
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
                const rel = path.relative(root, full).replace(/\\/g, '/');
                const lower = entry.name.toLowerCase();
                if (lower === 'dockerfile' || lower.startsWith('dockerfile.')) {
                    scannedFiles++;
                    findings.push(...scanDockerfile(rel, fs.readFileSync(full, 'utf8')));
                }
                else if (rel.includes('.github/workflows/') && (lower.endsWith('.yml') || lower.endsWith('.yaml'))) {
                    scannedFiles++;
                    findings.push(...scanGitHubWorkflow(rel, fs.readFileSync(full, 'utf8')));
                }
                else if (lower.endsWith('.yml') || lower.endsWith('.yaml')) {
                    const content = fs.readFileSync(full, 'utf8');
                    if (/apiVersion:|kind:\s*(?:Deployment|Pod|DaemonSet|StatefulSet)/i.test(content)) {
                        scannedFiles++;
                        findings.push(...scanKubernetesManifest(rel, content));
                    }
                }
            }
        }
    };
    walk(root);
    return { scannedFiles, findings };
}
//# sourceMappingURL=iacScanner.js.map