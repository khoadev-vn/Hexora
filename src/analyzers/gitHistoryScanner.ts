import { execFileSync } from 'node:child_process';
import path from 'node:path';
import { scanSecretsInContent, type SecretFinding } from './secretScanner.js';

export function scanGitHistoryForSecrets(targetDir = '.', maxCommits = 25): {
  targetDir: string;
  commitsScanned: number;
  historicalSecrets: Array<SecretFinding & { commit: string }>;
} {
  const root = path.resolve(targetDir);
  const safeLimit = Math.min(Math.max(1, maxCommits), 100);

  let logOut = '';
  try {
    logOut = execFileSync(
      'git',
      ['log', `-n`, String(safeLimit), '--pretty=format:===COMMIT:%H===', '-p', '--unified=0'],
      { cwd: root, encoding: 'utf8', maxBuffer: 10 * 1024 * 1024 }
    );
  } catch (err: any) {
    throw new Error(`git log failed in ${root}: ${err?.message || String(err)}`);
  }

  const sections = logOut.split('===COMMIT:').slice(1);
  const historicalSecrets: Array<SecretFinding & { commit: string }> = [];
  const seen = new Set<string>();

  for (const sec of sections) {
    const firstNewline = sec.indexOf('===');
    if (firstNewline < 0) continue;
    const commitHash = sec.slice(0, firstNewline).trim();
    const diffBody = sec.slice(firstNewline + 3);
    const addedLines = diffBody
      .split(/\r?\n/)
      .filter((l) => l.startsWith('+') && !l.startsWith('+++'))
      .map((l) => l.slice(1))
      .join('\n');

    if (!addedLines) continue;
    const found = scanSecretsInContent(`git:${commitHash.slice(0, 8)}`, addedLines);
    for (const f of found) {
      const dedupeKey = `${f.ruleId}:${f.redactedMatch}`;
      if (!seen.has(dedupeKey)) {
        seen.add(dedupeKey);
        historicalSecrets.push({ ...f, commit: commitHash.slice(0, 8) });
      }
    }
  }

  return {
    targetDir: root,
    commitsScanned: sections.length,
    historicalSecrets,
  };
}
