export interface AttackSurfaceNode {
    category: 'API_ROUTE' | 'AUTH_BOUNDARY' | 'EXEC_SINK' | 'SQL_SINK' | 'SSRF_SINK' | 'FILE_SINK' | 'WEB3_CALL' | 'LLM_PROMPT_SINK';
    filePath: string;
    line: number;
    snippet: string;
}
export declare function mapAttackSurface(targetDir?: string): {
    targetDir: string;
    filesScanned: number;
    summary: Record<string, number>;
    priorityAuditTargets: AttackSurfaceNode[];
};
//# sourceMappingURL=attackSurfaceMapper.d.ts.map