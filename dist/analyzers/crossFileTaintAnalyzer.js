import fs from 'node:fs';
import path from 'node:path';
import ts from 'typescript';
const IGNORE_DIRS = new Set(['node_modules', '.git', 'dist', 'build', '.next', 'coverage', '.hexora-results']);
const SOURCE_REGEX = /\b(?:req|request)\.(?:body|query|params|headers|cookies)|(?:searchParams|formData)\.(?:get|getAll)|process\.argv/;
const SANITIZER_REGEX = /\b(?:Number|parseInt|parseFloat|Boolean|encodeURIComponent|escape|sanitize|DOMPurify\.sanitize|path\.basename|validator\.\w+|zod\.\w+|schema\.parse)\s*\(/;
function collectTsJsFiles(root) {
    const out = [];
    const walk = (dir) => {
        for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
            if (IGNORE_DIRS.has(entry.name))
                continue;
            const full = path.join(dir, entry.name);
            if (entry.isDirectory())
                walk(full);
            else if (entry.isFile()) {
                const ext = path.extname(entry.name).toLowerCase();
                if (['.ts', '.tsx', '.js', '.jsx'].includes(ext) && !/\.(?:test|spec)\.[jt]sx?$/i.test(entry.name)) {
                    out.push(full);
                }
            }
        }
    };
    walk(root);
    return out;
}
function classifyDirectSink(callText) {
    if (/(?:^|\.)(?:query|execute|\$queryRawUnsafe|\$executeRawUnsafe)\s*\(/.test(callText)) {
        return { sinkType: 'SQL_INJECTION', cwe: 'CWE-89', severity: 'CRITICAL', remediation: 'Use parameterized queries ($1, ?) instead of interpolated SQL.' };
    }
    if (/(?:^|\.)(?:exec|execSync)\s*\(/.test(callText)) {
        return { sinkType: 'COMMAND_INJECTION', cwe: 'CWE-78', severity: 'CRITICAL', remediation: 'Use execFile or spawn with argument array and shell: false.' };
    }
    if (/^(?:eval|Function)\s*\(/.test(callText) || /\bnew\s+Function\s*\(/.test(callText)) {
        return { sinkType: 'CODE_EVAL', cwe: 'CWE-95', severity: 'CRITICAL', remediation: 'Remove dynamic eval/Function.' };
    }
    if (/(?:^|\.)(?:readFile|readFileSync|writeFile|writeFileSync|sendFile|createReadStream)\s*\(/.test(callText)) {
        return { sinkType: 'PATH_TRAVERSAL', cwe: 'CWE-22', severity: 'HIGH', remediation: 'Resolve canonical path and verify startsWith(baseDir + path.sep).' };
    }
    if (/^(?:fetch|axios\.(?:get|post|put|request)|http\.request)\s*\(/.test(callText)) {
        return { sinkType: 'SSRF', cwe: 'CWE-918', severity: 'HIGH', remediation: 'Validate URL allowlist and block private CIDRs.' };
    }
    if (/(?:^|\.)redirect\s*\(/.test(callText)) {
        return { sinkType: 'OPEN_REDIRECT', cwe: 'CWE-601', severity: 'HIGH', remediation: 'Enforce same-origin or strict redirect allowlist.' };
    }
    return null;
}
function getLine(sf, node) {
    return sf.getLineAndCharacterOfPosition(node.getStart(sf)).line + 1;
}
function resolveFunctionDecl(checker, callee) {
    let sym = checker.getSymbolAtLocation(callee);
    if (!sym)
        return null;
    if (sym.flags & ts.SymbolFlags.Alias) {
        sym = checker.getAliasedSymbol(sym);
    }
    const decl = sym.valueDeclaration || sym.declarations?.[0];
    if (!decl)
        return null;
    if (ts.isFunctionDeclaration(decl) || ts.isMethodDeclaration(decl) || ts.isArrowFunction(decl) || ts.isFunctionExpression(decl)) {
        return decl;
    }
    if (ts.isVariableDeclaration(decl) && decl.initializer && (ts.isArrowFunction(decl.initializer) || ts.isFunctionExpression(decl.initializer))) {
        return decl.initializer;
    }
    return null;
}
function getDeclKey(root, sf, node) {
    const rel = path.relative(root, sf.fileName).replace(/\\/g, '/');
    return `${rel}:${node.getStart(sf)}`;
}
export function scanCrossFileTaint(targetDir = '.') {
    const root = path.resolve(targetDir);
    const files = collectTsJsFiles(root);
    if (files.length === 0) {
        return { targetDir: root, filesInProgram: 0, functionsAnalyzed: 0, crossFileFindingsCount: 0, findings: [] };
    }
    const program = ts.createProgram(files, {
        allowJs: true,
        checkJs: false,
        target: ts.ScriptTarget.ES2022,
        module: ts.ModuleKind.NodeNext,
        moduleResolution: ts.ModuleResolutionKind.NodeNext,
        skipLibCheck: true,
    });
    const checker = program.getTypeChecker();
    const summaries = new Map();
    const fnNodes = [];
    const registerFn = (sf, node, explicitName) => {
        const rel = path.relative(root, sf.fileName).replace(/\\/g, '/');
        const key = getDeclKey(root, sf, node);
        const name = explicitName ||
            (node.name && ts.isIdentifier(node.name) ? node.name.text : undefined) ||
            `anon@${getLine(sf, node)}`;
        const params = node.parameters.map((p) => (ts.isIdentifier(p.name) ? p.name.text : p.name.getText(sf)));
        summaries.set(key, {
            key,
            name,
            file: rel,
            line: getLine(sf, node),
            params,
            sinks: [],
            returnTaintedFromParams: new Set(),
            returnsDirectSource: false,
        });
        fnNodes.push({ key, sf, node });
    };
    for (const sf of program.getSourceFiles()) {
        if (sf.isDeclarationFile || sf.fileName.includes('node_modules'))
            continue;
        const visitCollect = (n) => {
            if (ts.isFunctionDeclaration(n) || ts.isMethodDeclaration(n)) {
                registerFn(sf, n);
            }
            else if (ts.isVariableDeclaration(n) && n.initializer && (ts.isArrowFunction(n.initializer) || ts.isFunctionExpression(n.initializer))) {
                const name = ts.isIdentifier(n.name) ? n.name.text : undefined;
                registerFn(sf, n.initializer, name);
            }
            ts.forEachChild(n, visitCollect);
        };
        visitCollect(sf);
    }
    // Iterative fixed-point propagation (3 passes handles 3+ hop cross-file chains)
    for (let pass = 0; pass < 3; pass++) {
        for (const { key, sf, node } of fnNodes) {
            const sum = summaries.get(key);
            const paramTaint = new Map();
            sum.params.forEach((p, idx) => paramTaint.set(p, new Set([idx])));
            const exprParamDeps = (expr) => {
                const text = expr.getText(sf);
                if (SANITIZER_REGEX.test(text))
                    return { deps: new Set(), directSource: false };
                let directSource = SOURCE_REGEX.test(text);
                const deps = new Set();
                const scan = (n) => {
                    if (ts.isIdentifier(n)) {
                        const d = paramTaint.get(n.text);
                        if (d)
                            for (const idx of d)
                                deps.add(idx);
                    }
                    else if (ts.isCallExpression(n)) {
                        const targetDecl = resolveFunctionDecl(checker, n.expression);
                        if (targetDecl) {
                            const targetKey = getDeclKey(root, targetDecl.getSourceFile(), targetDecl);
                            const targetSum = summaries.get(targetKey);
                            if (targetSum) {
                                if (targetSum.returnsDirectSource)
                                    directSource = true;
                                for (const retParam of targetSum.returnTaintedFromParams) {
                                    const arg = n.arguments[retParam];
                                    if (arg) {
                                        const sub = exprParamDeps(arg);
                                        if (sub.directSource)
                                            directSource = true;
                                        for (const x of sub.deps)
                                            deps.add(x);
                                    }
                                }
                            }
                        }
                    }
                    ts.forEachChild(n, scan);
                };
                scan(expr);
                return { deps, directSource };
            };
            const visitBody = (n) => {
                if (ts.isVariableDeclaration(n) && n.initializer && ts.isIdentifier(n.name)) {
                    const res = exprParamDeps(n.initializer);
                    if (res.deps.size > 0) {
                        paramTaint.set(n.name.text, res.deps);
                    }
                    else if (SANITIZER_REGEX.test(n.initializer.getText(sf))) {
                        paramTaint.delete(n.name.text);
                    }
                }
                if (ts.isReturnStatement(n) && n.expression) {
                    const res = exprParamDeps(n.expression);
                    if (res.directSource)
                        sum.returnsDirectSource = true;
                    for (const d of res.deps)
                        sum.returnTaintedFromParams.add(d);
                }
                if (ts.isCallExpression(n)) {
                    const callText = n.getText(sf);
                    const directSink = classifyDirectSink(callText);
                    if (directSink) {
                        for (const arg of n.arguments) {
                            const res = exprParamDeps(arg);
                            for (const pIdx of res.deps) {
                                const sigId = `${pIdx}:${directSink.cwe}:${getLine(sf, n)}`;
                                if (!sum.sinks.some((s) => `${s.paramIndex}:${s.cwe}:${s.sinkLine}` === sigId)) {
                                    sum.sinks.push({
                                        paramIndex: pIdx,
                                        sinkType: directSink.sinkType,
                                        cwe: directSink.cwe,
                                        severity: directSink.severity,
                                        sinkFile: sum.file,
                                        sinkLine: getLine(sf, n),
                                        sinkExpr: callText.slice(0, 90),
                                        chainStep: `${sum.file}:${getLine(sf, n)} (${sum.name})`,
                                        remediation: directSink.remediation,
                                    });
                                }
                            }
                        }
                    }
                    // Cross-file callee propagation
                    const targetDecl = resolveFunctionDecl(checker, n.expression);
                    if (targetDecl) {
                        const targetKey = getDeclKey(root, targetDecl.getSourceFile(), targetDecl);
                        const targetSum = summaries.get(targetKey);
                        if (targetSum && targetKey !== key) {
                            for (const tsink of targetSum.sinks) {
                                const arg = n.arguments[tsink.paramIndex];
                                if (!arg)
                                    continue;
                                const res = exprParamDeps(arg);
                                for (const pIdx of res.deps) {
                                    const sigId = `${pIdx}:${tsink.cwe}:${tsink.sinkFile}:${tsink.sinkLine}`;
                                    if (!sum.sinks.some((s) => `${s.paramIndex}:${s.cwe}:${s.sinkFile}:${s.sinkLine}` === sigId)) {
                                        sum.sinks.push({
                                            ...tsink,
                                            paramIndex: pIdx,
                                            chainStep: `${sum.file}:${getLine(sf, n)} (${sum.name}) -> ${tsink.chainStep}`,
                                        });
                                    }
                                }
                            }
                        }
                    }
                }
                ts.forEachChild(n, visitBody);
            };
            if (node.body)
                visitBody(node.body);
        }
    }
    // Pass 2: Find Entry-Point Taint Sources flowing into cross-file sinks
    const findings = [];
    const seenFinding = new Set();
    for (const sf of program.getSourceFiles()) {
        if (sf.isDeclarationFile || sf.fileName.includes('node_modules'))
            continue;
        const rel = path.relative(root, sf.fileName).replace(/\\/g, '/');
        const taintedLocals = new Map();
        const isTaintedSourceExpr = (expr) => {
            const text = expr.getText(sf);
            if (SANITIZER_REGEX.test(text))
                return null;
            if (SOURCE_REGEX.test(text))
                return { line: getLine(sf, expr), expr: text.slice(0, 60) };
            let hit = null;
            const walkExpr = (n) => {
                if (hit)
                    return;
                if (ts.isIdentifier(n) && taintedLocals.has(n.text)) {
                    hit = taintedLocals.get(n.text);
                }
                else if (ts.isCallExpression(n)) {
                    const targetDecl = resolveFunctionDecl(checker, n.expression);
                    if (targetDecl) {
                        const targetSum = summaries.get(getDeclKey(root, targetDecl.getSourceFile(), targetDecl));
                        if (targetSum?.returnsDirectSource) {
                            hit = { line: getLine(sf, n), expr: n.getText(sf).slice(0, 60) };
                        }
                    }
                }
                ts.forEachChild(n, walkExpr);
            };
            walkExpr(expr);
            return hit;
        };
        const visitEntry = (n) => {
            if (ts.isVariableDeclaration(n) && n.initializer) {
                const hit = isTaintedSourceExpr(n.initializer);
                if (hit) {
                    if (ts.isIdentifier(n.name))
                        taintedLocals.set(n.name.text, hit);
                    else if (ts.isObjectBindingPattern(n.name)) {
                        for (const el of n.name.elements) {
                            if (ts.isIdentifier(el.name))
                                taintedLocals.set(el.name.text, hit);
                        }
                    }
                }
                else if (ts.isIdentifier(n.name) && SANITIZER_REGEX.test(n.initializer.getText(sf))) {
                    taintedLocals.delete(n.name.text);
                }
            }
            if (ts.isCallExpression(n)) {
                const targetDecl = resolveFunctionDecl(checker, n.expression);
                if (targetDecl) {
                    const targetSum = summaries.get(getDeclKey(root, targetDecl.getSourceFile(), targetDecl));
                    if (targetSum && targetSum.sinks.length > 0) {
                        for (const tsink of targetSum.sinks) {
                            if (tsink.sinkFile === rel)
                                continue; // focus on true cross-file flows
                            const arg = n.arguments[tsink.paramIndex];
                            if (!arg)
                                continue;
                            const hit = isTaintedSourceExpr(arg);
                            if (hit) {
                                const dedupe = `${rel}:${hit.line}:${tsink.sinkFile}:${tsink.sinkLine}:${tsink.cwe}`;
                                if (!seenFinding.has(dedupe)) {
                                    seenFinding.add(dedupe);
                                    findings.push({
                                        id: `XFILE-${tsink.cwe}-${hit.line}-${tsink.sinkLine}`,
                                        sinkType: tsink.sinkType,
                                        cwe: tsink.cwe,
                                        severity: tsink.severity,
                                        entryFile: rel,
                                        entryLine: hit.line,
                                        sinkFile: tsink.sinkFile,
                                        sinkLine: tsink.sinkLine,
                                        callChain: [`${rel}:${hit.line} (${hit.expr})`, ...tsink.chainStep.split(' -> ')],
                                        sinkExpr: tsink.sinkExpr,
                                        remediation: tsink.remediation,
                                    });
                                }
                            }
                        }
                    }
                }
            }
            ts.forEachChild(n, visitEntry);
        };
        visitEntry(sf);
    }
    return {
        targetDir: root,
        filesInProgram: files.length,
        functionsAnalyzed: summaries.size,
        crossFileFindingsCount: findings.length,
        findings,
    };
}
//# sourceMappingURL=crossFileTaintAnalyzer.js.map