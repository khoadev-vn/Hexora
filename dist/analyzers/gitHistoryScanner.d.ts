import { type SecretFinding } from './secretScanner.js';
export declare function scanGitHistoryForSecrets(targetDir?: string, maxCommits?: number): {
    targetDir: string;
    commitsScanned: number;
    historicalSecrets: Array<SecretFinding & {
        commit: string;
    }>;
};
//# sourceMappingURL=gitHistoryScanner.d.ts.map