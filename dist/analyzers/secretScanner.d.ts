export interface SecretFinding {
    id: string;
    ruleId: string;
    type: string;
    severity: 'CRITICAL' | 'HIGH' | 'MEDIUM';
    filePath: string;
    line: number;
    entropy: number;
    redactedMatch: string;
    remediation: string;
}
export declare function shannonEntropy(str: string): number;
export declare function scanSecretsInContent(filePath: string, content: string): SecretFinding[];
export declare function scanDirectoryForSecrets(targetDir: string): {
    scannedFiles: number;
    findings: SecretFinding[];
};
//# sourceMappingURL=secretScanner.d.ts.map