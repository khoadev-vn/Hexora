import fs from 'node:fs';
import path from 'node:path';
import ts from 'typescript';
const IGNORE_DIRS = new Set(['node_modules', '.git', 'dist', 'build', '.next', 'coverage', '.hexora-results']);
const SOURCE_REGEX = /\b(?:req|request)\.(?:body|query|params|headers|cookies)|(?:searchParams|formData)\.(?:get|getAll)|process\.argv/;
const SANITIZER_REGEX = /\b(?:Number|parseInt|parseFloat|Boolean|encodeURIComponent|escape|sanitize|DOMPurify\.sanitize|path\.basename|validator\.\w+|zod\.\w+|schema\.parse)\s*\(/;
function getLine(sf, node) {
    return sf.getLineAndCharacterOfPosition(node.getStart(sf)).line + 1;
}
function classifySink(callText) {
    if (/(?:^|\.)(?:query|execute|\$queryRawUnsafe|\$executeRawUnsafe)\s*\(/.test(callText)) {
        return { sinkType: 'SQL_INJECTION', cwe: 'CWE-89', severity: 'CRITICAL', remediation: 'Use parameterized queries ($1, ?) instead of interpolated SQL.' };
    }
    if (/(?:^|\.)(?:exec|execSync)\s*\(/.test(callText)) {
        return { sinkType: 'COMMAND_INJECTION', cwe: 'CWE-78', severity: 'CRITICAL', remediation: 'Use execFile or spawn with an argument array and shell: false.' };
    }
    if (/^(?:eval|Function)\s*\(/.test(callText) || /\bnew\s+Function\s*\(/.test(callText)) {
        return { sinkType: 'CODE_EVAL', cwe: 'CWE-95', severity: 'CRITICAL', remediation: 'Remove dynamic eval/Function; use safe structured parsing.' };
    }
    if (/(?:^|\.)(?:readFile|readFileSync|writeFile|writeFileSync|sendFile|createReadStream)\s*\(/.test(callText)) {
        return { sinkType: 'PATH_TRAVERSAL', cwe: 'CWE-22', severity: 'HIGH', remediation: 'Resolve canonical path and verify startsWith(baseDir + path.sep).' };
    }
    if (/^(?:fetch|axios\.(?:get|post|put|request)|http\.request)\s*\(/.test(callText)) {
        return { sinkType: 'SSRF', cwe: 'CWE-918', severity: 'HIGH', remediation: 'Validate URL against an allowlist and block RFC1918/169.254.0.0/16 IPs.' };
    }
    if (/(?:^|\.)redirect\s*\(/.test(callText)) {
        return { sinkType: 'OPEN_REDIRECT', cwe: 'CWE-601', severity: 'HIGH', remediation: 'Validate redirect target against same-origin or strict allowlist.' };
    }
    if (/(?:^|\.)send\s*\(/.test(callText)) {
        return { sinkType: 'DOM_XSS', cwe: 'CWE-79', severity: 'HIGH', remediation: 'Escape HTML output or return JSON via res.json().' };
    }
    return null;
}
export function analyzeAstTaintInCode(filePath, code) {
    const sf = ts.createSourceFile(filePath, code, ts.ScriptTarget.Latest, true);
    const findings = [];
    const taintedVars = new Map();
    const exprIsTainted = (node) => {
        const text = node.getText(sf);
        if (SANITIZER_REGEX.test(text))
            return null;
        if (SOURCE_REGEX.test(text)) {
            return { varName: text.slice(0, 40), line: getLine(sf, node), expr: text.slice(0, 60) };
        }
        let found = null;
        const scanIds = (n) => {
            if (found)
                return;
            if (ts.isIdentifier(n)) {
                const info = taintedVars.get(n.text);
                if (info)
                    found = { varName: n.text, line: info.line, expr: info.expr };
            }
            ts.forEachChild(n, scanIds);
        };
        scanIds(node);
        return found;
    };
    const visit = (node) => {
        if (ts.isVariableDeclaration(node) && node.initializer) {
            const initText = node.initializer.getText(sf);
            const t = exprIsTainted(node.initializer);
            if (t) {
                if (ts.isIdentifier(node.name)) {
                    taintedVars.set(node.name.text, { line: t.line, expr: initText.slice(0, 60) });
                }
                else if (ts.isObjectBindingPattern(node.name)) {
                    for (const el of node.name.elements) {
                        if (ts.isIdentifier(el.name)) {
                            taintedVars.set(el.name.text, { line: t.line, expr: initText.slice(0, 60) });
                        }
                    }
                }
            }
            else if (ts.isIdentifier(node.name) && SANITIZER_REGEX.test(initText)) {
                taintedVars.delete(node.name.text);
            }
        }
        if (ts.isCallExpression(node)) {
            const callText = node.getText(sf);
            const sink = classifySink(callText);
            if (sink) {
                for (const arg of node.arguments) {
                    const t = exprIsTainted(arg);
                    if (t) {
                        findings.push({
                            id: `AST-${sink.cwe}-${getLine(sf, node)}`,
                            sinkType: sink.sinkType,
                            cwe: sink.cwe,
                            severity: sink.severity,
                            filePath,
                            sourceLine: t.line,
                            sourceExpr: t.expr,
                            sinkLine: getLine(sf, node),
                            sinkExpr: callText.slice(0, 90),
                            taintedVar: t.varName,
                            remediation: sink.remediation,
                        });
                        break;
                    }
                }
            }
        }
        ts.forEachChild(node, visit);
    };
    visit(sf);
    return findings;
}
export function scanDirectoryAstTaint(targetDir = '.') {
    const root = path.resolve(targetDir);
    const findings = [];
    let filesAnalyzed = 0;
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
                if (!['.ts', '.tsx', '.js', '.jsx'].includes(ext))
                    continue;
                if (/\.(?:test|spec)\.[jt]sx?$/i.test(entry.name))
                    continue;
                try {
                    const code = fs.readFileSync(full, 'utf8');
                    filesAnalyzed++;
                    const rel = path.relative(root, full).replace(/\\/g, '/');
                    findings.push(...analyzeAstTaintInCode(rel, code));
                }
                catch {
                    // skip unreadable file
                }
            }
        }
    };
    walk(root);
    return { filesAnalyzed, findingsCount: findings.length, findings };
}
//# sourceMappingURL=astTaintAnalyzer.js.map