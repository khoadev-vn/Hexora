export interface OsvVulnResult {
    package: string;
    version: string;
    ecosystem: string;
    vulnerabilities: Array<{
        id: string;
        summary: string;
        aliases: string[];
    }>;
}
export declare function checkOsvLive(targetDir?: string): Promise<{
    manifestChecked: string | null;
    packagesQueried: number;
    vulnerableCount: number;
    results: OsvVulnResult[];
}>;
//# sourceMappingURL=osvScanner.d.ts.map