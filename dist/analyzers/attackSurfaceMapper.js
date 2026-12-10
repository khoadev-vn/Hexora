import fs from 'node:fs';
import path from 'node:path';
const IGNORE_DIRS = new Set(['node_modules', '.git', 'dist', 'build', '.next', 'coverage', '.hexora-results']);
const SURFACE_PATTERNS = [
    { category: 'API_ROUTE', regex: /\b(?:app|router)\.(?:get|post|put|patch|delete)\s*\(|@(?:Get|Post|Put|Delete|RequestMapping)|export\s+async\s+function\s+(?:GET|POST|PUT|DELETE)\b/ },
    { category: 'AUTH_BOUNDARY', regex: /\b(?:jwt\.verify|requireAuth|isAuthenticated|passport\.authenticate|getSession|verifyToken)\b/ },
    { category: 'EXEC_SINK', regex: /\b(?:child_process|execSync|execFile|spawn|os\.system|subprocess\.|eval\s*\(|new\s+Function)\b/ },
    { category: 'SQL_SINK', regex: /\b(?:SELECT\s+.+\s+FROM|INSERT\s+INTO|UPDATE\s+\w+\s+SET|\$queryRaw|\$executeRaw|\.raw\s*\()/i },
    { category: 'SSRF_SINK', regex: /\b(?:fetch|axios\.(?:get|post|request)|http\.request|urllib\.request)\s*\(/ },
    { category: 'FILE_SINK', regex: /\b(?:fs\.readFile|fs\.writeFile|createReadStream|sendFile|open\s*\([^)]*['"][wa])/ },
    { category: 'WEB3_CALL', regex: /\.(?:call|delegatecall)\s*\{|invoke_signed\s*\(|ecrecover\s*\(/ },
    { category: 'LLM_PROMPT_SINK', regex: /\b(?:chat\.completions\.create|messages\.create|generateContent)\b/ },
];
export function mapAttackSurface(targetDir = '.') {
    const root = path.resolve(targetDir);
    const nodes = [];
    let filesScanned = 0;
    const walk = (dir) => {
        for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
            if (IGNORE_DIRS.has(entry.name))
                continue;
            const full = path.join(dir, entry.name);
            if (entry.isDirectory()) {
                walk(full);
            }
            else if (entry.isFile()) {
                const ext = path.extname(entry.name).toLowerCase();
                if (!['.ts', '.tsx', '.js', '.jsx', '.py', '.go', '.rs', '.sol', '.php', '.java'].includes(ext))
                    continue;
                try {
                    const content = fs.readFileSync(full, 'utf8');
                    filesScanned++;
                    const rel = path.relative(root, full).replace(/\\/g, '/');
                    const lines = content.split(/\r?\n/);
                    for (let i = 0; i < lines.length; i++) {
                        const line = lines[i];
                        for (const sp of SURFACE_PATTERNS) {
                            if (sp.regex.test(line)) {
                                nodes.push({
                                    category: sp.category,
                                    filePath: rel,
                                    line: i + 1,
                                    snippet: line.trim().slice(0, 120),
                                });
                            }
                        }
                    }
                }
                catch {
                    // skip unreadable file
                }
            }
        }
    };
    walk(root);
    const summary = {};
    for (const n of nodes)
        summary[n.category] = (summary[n.category] ?? 0) + 1;
    return {
        targetDir: root,
        filesScanned,
        summary,
        priorityAuditTargets: nodes.slice(0, 100),
    };
}
//# sourceMappingURL=attackSurfaceMapper.js.map