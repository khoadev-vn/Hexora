import fs from 'node:fs';
import path from 'node:path';
export function buildSarifReport(findings, targetRoot) {
    const confirmed = findings.filter((f) => f.status !== 'DISPROVED');
    const rulesMap = new Map();
    for (const f of confirmed) {
        if (!rulesMap.has(f.ruleId)) {
            rulesMap.set(f.ruleId, {
                id: f.ruleId,
                name: f.title,
                shortDescription: { text: f.description || f.title },
            });
        }
    }
    const levelMap = {
        CRITICAL: 'error',
        HIGH: 'error',
        MEDIUM: 'warning',
        LOW: 'note',
        INFO: 'note',
    };
    return {
        $schema: 'https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json',
        version: '2.1.0',
        runs: [
            {
                tool: {
                    driver: {
                        name: 'Hexora Security Engine',
                        version: '2.0.0',
                        rules: [...rulesMap.values()],
                    },
                },
                originalUriBaseIds: {
                    '%SRCROOT%': { uri: `file:///${targetRoot.replace(/\\/g, '/')}/` },
                },
                results: confirmed.map((f) => ({
                    ruleId: f.ruleId,
                    level: levelMap[f.severity] || 'warning',
                    message: { text: `${f.title}: ${f.description}` },
                    locations: [
                        {
                            physicalLocation: {
                                artifactLocation: { uri: f.location.filePath.replace(/\\/g, '/'), uriBaseId: '%SRCROOT%' },
                                region: { startLine: Math.max(1, f.location.lineStart || 1) },
                            },
                        },
                    ],
                })),
            },
        ],
    };
}
export function writeSarifToDisk(findings, targetRoot, outFile = '.hexora-results/hexora.sarif') {
    const sarif = buildSarifReport(findings, targetRoot);
    const fullOut = path.resolve(targetRoot, outFile);
    fs.mkdirSync(path.dirname(fullOut), { recursive: true });
    fs.writeFileSync(fullOut, JSON.stringify(sarif, null, 2), 'utf8');
    return fullOut;
}
export function generateHardeningTemplates(projectName = 'Project') {
    return {
        securityMd: `# Security Policy (${projectName})\n\n## Reporting a Vulnerability\nPlease report security vulnerabilities privately via security@example.com or GitHub Private Vulnerability Reporting.\nDo not open public issues for unpatched vulnerabilities.\n`,
        cloudflareHeaders: `/*\n  Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; object-src 'none'; frame-ancestors 'none'; base-uri 'self';\n  Strict-Transport-Security: max-age=31536000; includeSubDomains; preload\n  X-Frame-Options: DENY\n  X-Content-Type-Options: nosniff\n  Referrer-Policy: strict-origin-when-cross-origin\n  Permissions-Policy: camera=(), microphone=(), geolocation=()\n`,
        githubWorkflow: `name: Hexora Security Gate\non: [push, pull_request]\njobs:\n  hexora:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - uses: actions/setup-node@v4\n        with:\n          node-version: '20'\n      - run: npx hexora scan .\n`,
    };
}
//# sourceMappingURL=sarifExporter.js.map