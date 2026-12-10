export interface SecuritySkillEntry {
    id: string;
    domain: string;
    cwe: string;
    owasp: string;
    mitreAttack: string;
    stack: string;
    vector: string;
    detectionSignal: string;
    remediationPattern: string;
    severity: 'CRITICAL' | 'HIGH' | 'MEDIUM';
}
export declare function getMassiveKnowledgeMatrix(): SecuritySkillEntry[];
export declare function searchMassiveKnowledge(query: string, domainFilter?: string, stackFilter?: string, limit?: number): {
    totalIndexedSkills: number;
    matchCount: number;
    results: SecuritySkillEntry[];
};
export declare function getMatrixStats(): {
    totalIndexedSkills: number;
    domains: number;
    stacks: number;
    domainBreakdown: Array<{
        domain: string;
        count: number;
        cwe: string;
    }>;
};
//# sourceMappingURL=massiveKnowledgeMatrix.d.ts.map