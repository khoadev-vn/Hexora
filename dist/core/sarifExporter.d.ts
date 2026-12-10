import type { VulnerabilityFinding } from '../types/index.js';
export declare function buildSarifReport(findings: VulnerabilityFinding[], targetRoot: string): Record<string, unknown>;
export declare function writeSarifToDisk(findings: VulnerabilityFinding[], targetRoot: string, outFile?: string): string;
export declare function generateHardeningTemplates(projectName?: string): {
    securityMd: string;
    cloudflareHeaders: string;
    githubWorkflow: string;
};
//# sourceMappingURL=sarifExporter.d.ts.map