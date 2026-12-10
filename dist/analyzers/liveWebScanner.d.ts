export interface HttpSecurityFinding {
    id: string;
    severity: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'INFO';
    headerOrSurface: string;
    issue: string;
    remediation: string;
}
export declare function auditLiveHttpHeaders(url: string): Promise<{
    url: string;
    status: number;
    score: number;
    headers: Record<string, string>;
    findings: HttpSecurityFinding[];
}>;
export declare function probeExposedPaths(baseUrl: string): Promise<{
    baseUrl: string;
    exposed: Array<{
        path: string;
        status: number;
        risk: string;
        evidenceMatched: boolean;
    }>;
    securityTxtPresent: boolean;
}>;
//# sourceMappingURL=liveWebScanner.d.ts.map