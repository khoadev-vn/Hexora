import fs from 'node:fs';
import path from 'node:path';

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

type OsvEcosystem = 'npm' | 'PyPI' | 'Packagist' | 'Go';

export async function checkOsvLive(targetDir = '.'): Promise<{
  manifestChecked: string | null;
  packagesQueried: number;
  vulnerableCount: number;
  results: OsvVulnResult[];
}> {
  const root = path.resolve(targetDir);
  const pkgPath = path.join(root, 'package.json');
  const reqPath = path.join(root, 'requirements.txt');
  const composerLockPath = path.join(root, 'composer.lock');
  const composerJsonPath = path.join(root, 'composer.json');
  const goModPath = path.join(root, 'go.mod');

  const queries: Array<{ pkg: string; version: string; ecosystem: OsvEcosystem }> = [];
  let manifestChecked: string | null = null;

  if (fs.existsSync(pkgPath)) {
    manifestChecked = 'package.json';
    const pkg = JSON.parse(fs.readFileSync(pkgPath, 'utf8')) as {
      dependencies?: Record<string, string>;
      devDependencies?: Record<string, string>;
    };
    const allDeps = { ...(pkg.dependencies || {}), ...(pkg.devDependencies || {}) };
    for (const [name, rawVer] of Object.entries(allDeps)) {
      const cleanVer = rawVer.replace(/^[\^~>=<\s]+/, '').split(' ')[0];
      if (/^\d+\.\d+\.\d+/.test(cleanVer)) {
        queries.push({ pkg: name, version: cleanVer, ecosystem: 'npm' });
      }
    }
  } else if (fs.existsSync(composerLockPath)) {
    manifestChecked = 'composer.lock';
    const lock = JSON.parse(fs.readFileSync(composerLockPath, 'utf8')) as {
      packages?: Array<{ name?: string; version?: string }>;
      'packages-dev'?: Array<{ name?: string; version?: string }>;
    };
    const allPkgs = [...(lock.packages || []), ...(lock['packages-dev'] || [])];
    for (const p of allPkgs) {
      if (!p.name || !p.version) continue;
      const cleanVer = p.version.replace(/^v/i, '').trim();
      if (/^\d+\.\d+/.test(cleanVer)) {
        queries.push({ pkg: p.name, version: cleanVer, ecosystem: 'Packagist' });
      }
    }
  } else if (fs.existsSync(composerJsonPath)) {
    manifestChecked = 'composer.json';
    const cj = JSON.parse(fs.readFileSync(composerJsonPath, 'utf8')) as {
      require?: Record<string, string>;
      'require-dev'?: Record<string, string>;
    };
    const allDeps = { ...(cj.require || {}), ...(cj['require-dev'] || {}) };
    for (const [name, rawVer] of Object.entries(allDeps)) {
      if (name === 'php' || name.startsWith('ext-')) continue;
      const cleanVer = rawVer.replace(/^[\^~>=<v\s]+/i, '').split(/[,\s|]+/)[0];
      if (/^\d+\.\d+/.test(cleanVer)) {
        queries.push({ pkg: name, version: cleanVer, ecosystem: 'Packagist' });
      }
    }
  } else if (fs.existsSync(reqPath)) {
    manifestChecked = 'requirements.txt';
    const lines = fs.readFileSync(reqPath, 'utf8').split(/\r?\n/);
    for (const line of lines) {
      const m = line.trim().match(/^([A-Za-z0-9_.-]+)==([0-9A-Za-z.-]+)/);
      if (m) queries.push({ pkg: m[1], version: m[2], ecosystem: 'PyPI' });
    }
  } else if (fs.existsSync(goModPath)) {
    manifestChecked = 'go.mod';
    const lines = fs.readFileSync(goModPath, 'utf8').split(/\r?\n/);
    for (const line of lines) {
      const m = line.trim().match(/^([a-zA-Z0-9._\-/]+)\s+v([0-9]+\.[0-9]+\.[0-9]+[0-9A-Za-z.-]*)/);
      if (m) queries.push({ pkg: m[1], version: m[2], ecosystem: 'Go' });
    }
  }

  if (queries.length === 0) {
    return { manifestChecked, packagesQueried: 0, vulnerableCount: 0, results: [] };
  }

  const batch = queries.slice(0, 60);
  const res = await fetch('https://api.osv.dev/v1/querybatch', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      queries: batch.map((q) => ({
        version: q.version,
        package: { name: q.pkg, ecosystem: q.ecosystem },
      })),
    }),
  });

  if (!res.ok) {
    throw new Error(`OSV API returned HTTP ${res.status}`);
  }

  const data = (await res.json()) as {
    results?: Array<{ vulns?: Array<{ id: string; summary?: string; aliases?: string[] }> }>;
  };

  const vulnerableResults: OsvVulnResult[] = [];
  (data.results || []).forEach((r, idx) => {
    const vulns = r.vulns || [];
    if (vulns.length > 0) {
      const q = batch[idx];
      vulnerableResults.push({
        package: q.pkg,
        version: q.version,
        ecosystem: q.ecosystem,
        vulnerabilities: vulns.map((v) => ({
          id: v.id,
          summary: v.summary || 'Known advisory',
          aliases: v.aliases || [],
        })),
      });
    }
  });

  return {
    manifestChecked,
    packagesQueried: batch.length,
    vulnerableCount: vulnerableResults.length,
    results: vulnerableResults,
  };
}
