export interface CrossFileTaintFinding {
    id: string;
    sinkType: 'SQL_INJECTION' | 'COMMAND_INJECTION' | 'CODE_EVAL' | 'PATH_TRAVERSAL' | 'SSRF' | 'OPEN_REDIRECT' | 'DOM_XSS';
    cwe: string;
    severity: 'CRITICAL' | 'HIGH';
    entryFile: string;
    entryLine: number;
    sinkFile: string;
    sinkLine: number;
    callChain: string[];
    sinkExpr: string;
    remediation: string;
}
export declare function scanCrossFileTaint(targetDir?: string): {
    targetDir: string;
    filesInProgram: number;
    functionsAnalyzed: number;
    crossFileFindingsCount: number;
    findings: CrossFileTaintFinding[];
};
//# sourceMappingURL=crossFileTaintAnalyzer.d.ts.map