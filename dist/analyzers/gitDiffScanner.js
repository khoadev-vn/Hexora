import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { SastScanner } from './sastScanner.js';
import { AdversarialVerifier } from '../core/adversarialVerifier.js';
import { scanSecretsInContent } from './secretScanner.js';
export function scanGitDiff(targetDir = '.', mode = 'working') {
    const root = path.resolve(targetDir);
    const diffArgs = mode === 'staged'
        ? ['diff', '--cached', '--name-only', '--diff-filter=ACMR']
        : mode === 'head'
            ? ['diff', 'HEAD~1', '--name-only', '--diff-filter=ACMR']
            : ['diff', '--name-only', '--diff-filter=ACMR'];
    let changedFiles = [];
    try {
        const raw = execFileSync('git', diffArgs, { cwd: root, encoding: 'utf8' });
        changedFiles = raw
            .split(/\r?\n/)
            .map((s) => s.trim())
            .filter(Boolean);
    }
    catch (err) {
        throw new Error(`git diff failed in ${root}: ${err?.message || String(err)}`);
    }
    const scanner = new SastScanner();
    const verifier = new AdversarialVerifier();
    const confirmedVulnerabilities = [];
    const secretFindings = [];
    for (const rel of changedFiles) {
        const full = path.join(root, rel);
        try {
            const candidates = scanner.scanSingleFile(full, root);
            for (const c of candidates) {
                const verified = verifier.verifyFinding(c);
                if (verified.status === 'CONFIRMED') {
                    confirmedVulnerabilities.push({
                        ruleId: verified.ruleId,
                        severity: verified.severity,
                        filePath: rel,
                        line: verified.location.lineStart,
                        title: verified.title,
                        snippet: verified.location.snippet,
                    });
                }
            }
            const content = fs.readFileSync(full, 'utf8');
            secretFindings.push(...scanSecretsInContent(rel, content));
        }
        catch {
            // skip binary or unreadable changed file
        }
    }
    return {
        targetDir: root,
        mode,
        changedFilesCount: changedFiles.length,
        changedFiles,
        confirmedVulnerabilities,
        secretFindings,
    };
}
//# sourceMappingURL=gitDiffScanner.js.map