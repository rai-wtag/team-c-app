// Flattens a Trivy report (--list-all-pkgs) and a Renovate dry-run report into one
// DefectDojo "Generic Findings Import" file. One row per:
//   - vulnerability of a package (Trivy)            title "CVE-… in <pkg> [<current> → <fixed>]"
//   - update Renovate proposes for a package         title "Update <pkg> (<current> → <new>) <type>"
//   - package with neither                           title "<pkg> <version>: up to date"
// Package names are always written the way Trivy writes them, also on Renovate rows.
//
// Usage: node flatten.mjs <trivy-report.json> <renovate-report.json> <out.json>
// Env:   INCLUDE_TRANSITIVE=true  also lists sub-dependencies (default: direct packages only)
import fs from 'node:fs';
import path from 'node:path';

const [trivyPath, renovatePath, outPath] = process.argv.slice(2);
const trivy = JSON.parse(fs.readFileSync(trivyPath, 'utf8'));
// Both reports are required: the import closes every finding missing from the list, so a
// missing Renovate report would close all update rows.
const renovate = JSON.parse(fs.readFileSync(renovatePath, 'utf8'));
if (!Object.keys(renovate.repositories || {}).length) throw new Error(`${renovatePath} lists no repository`);
const includeTransitive = process.env.INCLUDE_TRANSITIVE === 'true';

// Trivy and Renovate are joined on (ecosystem, folder, normalised name): Trivy reads the
// lockfile (web/package-lock.json), Renovate the manifest next to it (web/package.json).
// Ecosystem = PURL type on the Trivy side, mapped from the datasource on the Renovate side.
const ECOSYSTEM = { npm: 'npm', pypi: 'pypi', maven: 'maven', rubygems: 'gem', go: 'golang', crate: 'cargo', packagist: 'composer', nuget: 'nuget' };
const norm = name => name.toLowerCase().replace(/[-_.]+/g, '-');
const key = (eco, file, name) => `${eco}|${path.dirname(file)}|${norm(name)}`;
// Python names are case-insensitive and treat - _ . alike (PEP 503): PyJWT and pyjwt are one
// package, so they are written in normalised form. Other ecosystems keep the name as is.
const displayName = (eco, name) => (eco === 'pypi' ? norm(name) : name);
// Trivy may list one fixed version per release line ("2.2.2, 1.0.2"): the title shows the
// lowest one above the installed version. Parts are compared as numbers where they are numbers.
const compareVersions = (a, b) => {
  const pa = a.split(/[^0-9A-Za-z]+/), pb = b.split(/[^0-9A-Za-z]+/);
  for (let i = 0; i < Math.max(pa.length, pb.length); i++) {
    const x = pa[i] ?? '0', y = pb[i] ?? '0';
    const d = /^\d+$/.test(x) && /^\d+$/.test(y) ? Number(x) - Number(y) : x.localeCompare(y);
    if (d) return d;
  }
  return 0;
};
const fixTarget = (installed, fixed) => {
  const options = fixed.split(',').map(s => s.trim()).filter(Boolean);
  return options.filter(v => compareVersions(v, installed) > 0).sort(compareVersions)[0] || options[0];
};
const SEVERITY = { CRITICAL: 'Critical', HIGH: 'High', MEDIUM: 'Medium', LOW: 'Low' };

// Packages Trivy found, per lockfile. Files without a dependency graph (requirements.txt,
// gradle.lockfile) have no Relationship: every package listed there is taken as direct.
const packages = new Map(); // key -> package
for (const result of trivy.Results || []) {
  const vulns = result.Vulnerabilities || [];
  for (const p of result.Packages || []) {
    const purl = p.Identifier?.PURL || '';
    const relationship = p.Relationship || 'direct';
    if (!purl || relationship === 'root' || (relationship !== 'direct' && !includeTransitive)) continue;
    const eco = purl.slice(4, purl.indexOf('/'));
    const k = key(eco, result.Target, p.Name);
    if (packages.has(k)) continue;
    packages.set(k, {
      name: displayName(eco, p.Name), written: p.Name, version: p.Version, eco, file: result.Target, relationship, purl,
      vulns: vulns.filter(v => v.PkgName === p.Name && v.InstalledVersion === p.Version),
      updates: [],
    });
  }
}

if (!packages.size) {
  console.log(`::error::${trivyPath} lists no package: refusing to continue (the import would close every vulnerability)`);
  process.exit(1);
}

// Updates Renovate proposes, attached to the matching Trivy package. A dependency Trivy did not
// see (e.g. a version range without a lockfile) still gets its rows, under Renovate's name.
const unmatched = [];
for (const repo of Object.values(renovate?.repositories || {})) {
  for (const files of Object.values(repo.packageFiles || {})) {
    for (const file of files) {
      for (const d of file.deps || []) {
        if (d.skipReason || !(d.updates || []).length) continue;
        const eco = ECOSYSTEM[d.datasource] || d.datasource;
        let pkg = packages.get(key(eco, file.packageFile, d.packageName || d.depName));
        if (!pkg) {
          const current = d.lockedVersion || d.currentVersion || d.currentValue;
          pkg = { name: displayName(eco, d.depName), written: d.depName, version: current, eco, file: file.packageFile, relationship: 'direct', purl: '', vulns: [], updates: [] };
          unmatched.push(`${eco} ${d.depName} ${current} (${file.packageFile})`);
        }
        pkg.updates.push(...d.updates.map(u => ({ ...u, manifest: file.packageFile, currentValue: d.currentValue })));
        if (!packages.has(key(pkg.eco, pkg.file, pkg.name))) packages.set(key(pkg.eco, pkg.file, pkg.name), pkg);
      }
    }
  }
}

// DefectDojo identifies a Generic finding by title + description + file path (+ cwe, line), so
// those only hold values that never change for the same package version. Severity, fixed
// version and advice go in their own fields, which may change between runs.
const findings = [];
const packageLines = p => [
  `**Package:** ${p.name} ${p.version}`,
  ...(p.written !== p.name ? [`**Written in the file as:** ${p.written}`] : []),
  `**Ecosystem:** ${p.eco}`,
  `**File:** ${p.file}`,
  `**Dependency:** ${p.relationship}`,
  ...(p.purl ? [`**PURL:** ${p.purl}`] : []),
];
const base = (p, tags) => ({
  component_name: p.name, component_version: p.version, file_path: p.file,
  static_finding: true, tags: [p.eco, p.relationship, ...tags],
});

for (const p of [...packages.values()].sort((a, b) => a.file.localeCompare(b.file) || a.name.localeCompare(b.name))) {
  const seen = new Set();
  for (const v of p.vulns) {
    if (seen.has(v.VulnerabilityID)) continue;
    seen.add(v.VulnerabilityID);
    findings.push({
      ...base(p, ['vulnerability', 'trivy']),
      title: `${v.VulnerabilityID} in ${p.name} [${p.version} → ${v.FixedVersion ? fixTarget(p.version, v.FixedVersion) : 'no fix yet'}]`,
      severity: SEVERITY[v.Severity] || 'Info',
      description: [
        '**Type:** vulnerability (Trivy)', ...packageLines(p),
        `**Vulnerability:** ${v.VulnerabilityID}${v.Title ? ` – ${v.Title}` : ''}`,
      ].join('\n\n'),
      mitigation: v.FixedVersion
        ? `Upgrade ${p.name} ${p.version} to a fixed version (fixed in: ${v.FixedVersion}).`
        : `No fixed version of ${p.name} published yet.`,
      vulnerability_ids: [v.VulnerabilityID, ...(v.VendorIDs || [])],
      fix_available: !!v.FixedVersion,
      ...(v.FixedVersion ? { fix_version: v.FixedVersion } : {}),
      references: v.PrimaryURL || '',
      unique_id_from_tool: `trivy|${p.file}|${p.name}|${p.version}|${v.VulnerabilityID}`,
    });
  }
  for (const u of p.updates) {
    const type = u.updateType || 'update';
    findings.push({
      ...base(p, ['update', 'renovate', type]),
      title: `Update ${p.name} (${p.version} → ${u.newVersion}) ${type}`,
      severity: 'Info',
      description: [
        '**Type:** update (Renovate)', ...packageLines(p),
        `**Current version:** ${p.version} (${u.manifest}: ${u.currentValue})`,
        `**Update:** ${u.newVersion} (${type})`,
      ].join('\n\n'),
      mitigation: `Change ${p.name} in ${u.manifest} from ${u.currentValue} to ${u.newValue}${type === 'major' ? ' (major: check the release notes for breaking changes)' : ''}.`,
      unique_id_from_tool: `renovate|${p.file}|${p.name}|${p.version}|${u.newVersion}`,
    });
  }
  if (!p.vulns.length && !p.updates.length) {
    findings.push({
      ...base(p, ['ok']),
      title: `${p.name} ${p.version}: up to date`,
      severity: 'Info',
      description: ['**Type:** package without vulnerability or update', ...packageLines(p)].join('\n\n'),
      unique_id_from_tool: `ok|${p.file}|${p.name}|${p.version}`,
    });
  }
}

if (!findings.length) {
  console.log('::error::No packages found: refusing to write an empty list (the import would close every finding)');
  process.exit(1);
}
fs.writeFileSync(outPath, JSON.stringify({ findings }, null, 2));
const count = t => findings.filter(f => f.tags.includes(t)).length;
console.log(`${packages.size} packages → ${findings.length} rows: ${count('vulnerability')} vulnerabilities, ${count('update')} updates, ${count('ok')} up to date`);
for (const u of unmatched) console.log(`::warning::Renovate dependency not found in the Trivy report (rows use Renovate's data):${u}`);
