import { type SecretFinding } from './secretScanner.js';
export interface GitDiffScanResult {
    targetDir: string;
    mode: string;
    changedFilesCount: number;
    changedFiles: string[];
    confirmedVulnerabilities: Array<{
        ruleId: string;
        severity: string;
        filePath: string;
        line: number;
        title: string;
        snippet: string;
    }>;
    secretFindings: SecretFinding[];
}
export declare function scanGitDiff(targetDir?: string, mode?: 'staged' | 'working' | 'head'): GitDiffScanResult;
//# sourceMappingURL=gitDiffScanner.d.ts.map