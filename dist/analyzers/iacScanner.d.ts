export interface IacFinding {
    ruleId: string;
    platform: 'DOCKER' | 'GITHUB_ACTIONS' | 'KUBERNETES' | 'TERRAFORM';
    severity: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW';
    filePath: string;
    line: number;
    title: string;
    remediation: string;
}
export declare function scanDirectoryForIac(targetDir: string): {
    scannedFiles: number;
    findings: IacFinding[];
};
//# sourceMappingURL=iacScanner.d.ts.map