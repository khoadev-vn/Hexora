export interface TaintFinding {
    id: string;
    sinkType: 'SQL_INJECTION' | 'COMMAND_INJECTION' | 'CODE_EVAL' | 'PATH_TRAVERSAL' | 'SSRF' | 'OPEN_REDIRECT' | 'DOM_XSS';
    cwe: string;
    severity: 'CRITICAL' | 'HIGH';
    filePath: string;
    sourceLine: number;
    sourceExpr: string;
    sinkLine: number;
    sinkExpr: string;
    taintedVar: string;
    remediation: string;
}
export declare function analyzeAstTaintInCode(filePath: string, code: string): TaintFinding[];
export declare function scanDirectoryAstTaint(targetDir?: string): {
    filesAnalyzed: number;
    findingsCount: number;
    findings: TaintFinding[];
};
//# sourceMappingURL=astTaintAnalyzer.d.ts.map