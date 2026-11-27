'use strict';
// Offline static parser for Package.swift, Package.resolved, Podfile and Podfile.lock.

function detectFormat(fileName, text) {
  const base = String(fileName || '').toLowerCase();
  if (base === 'package.swift') return 'Swift Package Manifest';
  if (base === 'package.resolved') return 'Swift Package Resolved';
  if (base === 'podfile') return 'CocoaPods Podfile';
  if (base === 'podfile.lock') return 'CocoaPods Lockfile';
  if (/swift-tools-version|import\s+PackageDescription/.test(text)) return 'Swift Package Manifest';
  if (/^\s*\{[\s\S]*"pins"\s*:/.test(text)) return 'Swift Package Resolved';
  if (/^PODS:\s*$/m.test(text) && /^COCOAPODS:/m.test(text)) return 'CocoaPods Lockfile';
  if (/^\s*(platform\s+:ios|target\s+['"]|pod\s+['"])/m.test(text)) return 'CocoaPods Podfile';
  return 'Swift Manifest';
}

function lineOfOffset(text, idx) {
  let n = 1;
  for (let i = 0; i < idx && i < text.length; i += 1) {
    if (text.charCodeAt(i) === 10) n += 1;
  }
  return n;
}

function addFinding(findings, targetRow, { line, severity, rule, target, message }) {
  const f = { line: line || 1, severity, rule, target, message };
  findings.push(f);
  if (targetRow) {
    targetRow.findings.push(f);
    if (severity === 'error') targetRow.errorCount += 1;
    else targetRow.warningCount += 1;
    targetRow.risk = targetRow.errorCount > 0 ? 'error' : 'warning';
    targetRow.security = targetRow.errorCount > 0 ? 'error' : 'warning';
  }
}

function parsePackageSwift(text) {
  const rows = [];
  const depItems = [];
  const targetItems = [];
  const hygieneItems = [];
  const findings = [];
  const lines = text.split(/\r?\n/);

  const pushRow = (r) => {
    const row = {
      index: rows.length + 1,
      line: r.line || 1,
      name: r.name || '',
      scope: r.scope || 'package',
      kind: r.kind || 'setting',
      value: r.value || '',
      badge: r.badge || 'SPM',
      security: 'ok',
      risk: 'ok',
      errorCount: 0,
      warningCount: 0,
      raw: r.raw || '',
      findings: [],
      attrs: r.attrs || {},
    };
    rows.push(row);
    return row;
  };

  // swift-tools-version
  const toolsM = /swift-tools-version:\s*([0-9.]+)/.exec(text);
  if (toolsM) {
    const ln = lineOfOffset(text, toolsM.index);
    const ver = toolsM[1];
    const row = pushRow({ line: ln, name: 'swift-tools-version', scope: 'package', kind: 'setting', badge: 'SWIFT', value: ver, raw: lines[ln - 1] || toolsM[0], attrs: { swiftToolsVersion: ver } });
    if (parseFloat(ver) < 5.7) {
      addFinding(findings, row, { line: ln, severity: 'warning', rule: 'spm.old-tools-version', target: 'swift-tools-version', message: `swift-tools-version ${ver} is older than 5.7.` });
    }
    hygieneItems.push({ line: ln, check: 'swift-tools-version', target: ver, status: row.risk, detail: row.findings[0] ? row.findings[0].message : 'Modern Swift tools version.' });
  }

  // Package name
  const pkgNameM = /Package\s*\(\s*[\s\S]*?name:\s*"([^"]+)"/.exec(text);
  if (pkgNameM) {
    const ln = lineOfOffset(text, pkgNameM.index);
    pushRow({ line: ln, name: pkgNameM[1], scope: 'package', kind: 'setting', badge: 'PKG', value: 'Package name', raw: lines[ln - 1] || pkgNameM[0], attrs: { packageName: pkgNameM[1] } });
  }

  // Platforms: .iOS(.v15), .macOS(.v13), .tvOS(.v15), .watchOS(.v8), .visionOS(.v1)
  const platRe = /\.(iOS|macOS|tvOS|watchOS|visionOS)\s*\(\s*(?:\.v(\d+(?:_\d+)?)|"([^"]+)")\s*\)/g;
  let pm;
  while ((pm = platRe.exec(text)) !== null) {
    const ln = lineOfOffset(text, pm.index);
    const platform = pm[1];
    const minVer = (pm[2] || pm[3] || '').replace(/_/g, '.');
    const row = pushRow({ line: ln, name: platform, scope: 'platforms', kind: 'target', badge: 'PLAT', value: `>= ${minVer}`, raw: lines[ln - 1] || pm[0], attrs: { platform, minVersion: minVer } });
    const maj = parseInt(minVer.split('.')[0], 10);
    if ((platform === 'iOS' && maj < 13) || (platform === 'macOS' && maj < 11)) {
      addFinding(findings, row, { line: ln, severity: 'warning', rule: 'spm.old-platform-target', target: platform, message: `Deployment target ${platform} ${minVer} is below modern baseline.` });
      hygieneItems.push({ line: ln, check: 'platform-target', target: `${platform} ${minVer}`, status: 'warning', detail: 'Outdated deployment target.' });
    }
    targetItems.push({ line: ln, group: 'platform', name: platform, target: `>= ${minVer}`, status: row.risk, detail: row.findings[0] ? row.findings[0].message : 'Minimum deployment target.' });
  }

  // Dependencies: .package(url: "...", ...) or .package(path: "...")
  const depRe = /\.package\s*\(([^)]+)\)/g;
  let dm;
  while ((dm = depRe.exec(text)) !== null) {
    const ln = lineOfOffset(text, dm.index);
    const body = dm[1];
    const urlM = /\burl:\s*"([^"]+)"/.exec(body);
    const pathM = /\bpath:\s*"([^"]+)"/.exec(body);
    const fromM = /\bfrom:\s*"([^"]+)"/.exec(body);
    const exactM = /\bexact:\s*"([^"]+)"/.exec(body);
    const branchM = /\bbranch:\s*"([^"]+)"/.exec(body);
    const revM = /\brevision:\s*"([^"]+)"/.exec(body);
    const rangeM = /"(\d+\.\d+\.\d+)"\s*\.\.<\s*"(\d+\.\d+\.\d+)"/.exec(body);
    const source = urlM ? urlM[1] : (pathM ? `path:${pathM[1]}` : 'unknown');
    const name = urlM ? urlM[1].replace(/\.git$/, '').split('/').pop() : (pathM ? pathM[1] : 'package');
    const pin = exactM ? `exact ${exactM[1]}` : (fromM ? `from ${fromM[1]}` : (revM ? `rev ${revM[1].slice(0, 10)}` : (branchM ? `branch ${branchM[1]}` : (rangeM ? `${rangeM[1]}..<${rangeM[2]}` : (pathM ? 'local path' : 'unpinned')))));

    const row = pushRow({ line: ln, name, scope: 'spm.dep', kind: 'package', badge: 'DEP', value: `${pin} (${source})`, raw: lines[ln - 1] || dm[0], attrs: { name, pin, source } });
    if (urlM && /^http:\/\//i.test(urlM[1])) {
      addFinding(findings, row, { line: ln, severity: 'error', rule: 'spm.http-url', target: name, message: `Package "${name}" uses insecure http:// URL (${urlM[1]}).` });
      hygieneItems.push({ line: ln, check: 'http-source', target: name, status: 'error', detail: urlM[1] });
    }
    if (branchM) {
      addFinding(findings, row, { line: ln, severity: 'warning', rule: 'spm.unpinned-branch', target: name, message: `Package "${name}" tracks floating branch "${branchM[1]}" instead of a version or revision.` });
      hygieneItems.push({ line: ln, check: 'unpinned-branch', target: name, status: 'warning', detail: `Tracks branch ${branchM[1]}.` });
    }
    if (pathM) {
      addFinding(findings, row, { line: ln, severity: 'warning', rule: 'spm.local-path', target: name, message: `Package "${name}" uses local path override "${pathM[1]}".` });
      hygieneItems.push({ line: ln, check: 'local-path', target: name, status: 'warning', detail: pathM[1] });
    }
    depItems.push({ line: ln, scope: 'SPM', name, version: pin, source, status: row.risk, detail: row.findings.length ? row.findings.map((f) => f.message).join(' ') : 'Pinned Swift package.' });
  }

  // Targets: .target, .executableTarget, .testTarget, .binaryTarget, .plugin
  const tgtRe = /\.(target|executableTarget|testTarget|binaryTarget|plugin)\s*\(([\s\S]*?)\n\s*\)/g;
  let tm;
  while ((tm = tgtRe.exec(text)) !== null) {
    const ln = lineOfOffset(text, tm.index);
    const tType = tm[1];
    const body = tm[2];
    const nM = /\bname:\s*"([^"]+)"/.exec(body);
    const tName = nM ? nM[1] : tType;
    const urlM = /\burl:\s*"([^"]+)"/.exec(body);
    const checksumM = /\bchecksum:\s*"([^"]+)"/.exec(body);
    const row = pushRow({ line: ln, name: tName, scope: tType, kind: 'target', badge: tType === 'binaryTarget' ? 'BIN' : 'TGT', value: urlM ? urlM[1] : tType, raw: lines[ln - 1] || tm[0].slice(0, 120), attrs: { targetType: tType, url: urlM ? urlM[1] : '', hasChecksum: !!checksumM } });
    if (tType === 'binaryTarget' && urlM) {
      if (/^http:\/\//i.test(urlM[1])) {
        addFinding(findings, row, { line: ln, severity: 'error', rule: 'spm.binary-http-url', target: tName, message: `binaryTarget "${tName}" downloads over insecure http:// (${urlM[1]}).` });
        hygieneItems.push({ line: ln, check: 'binary-http', target: tName, status: 'error', detail: urlM[1] });
      }
      if (!checksumM) {
        addFinding(findings, row, { line: ln, severity: 'error', rule: 'spm.binary-missing-checksum', target: tName, message: `binaryTarget "${tName}" is missing a SHA256 checksum.` });
        hygieneItems.push({ line: ln, check: 'binary-checksum', target: tName, status: 'error', detail: 'Missing checksum on remote binaryTarget.' });
      }
    }
    targetItems.push({ line: ln, group: tType, name: tName, target: urlM ? urlM[1] : 'source target', status: row.risk, detail: row.findings[0] ? row.findings[0].message : `SwiftPM ${tType}.` });
  }

  return { rows, depItems, targetItems, hygieneItems, findings };
}

function parsePackageResolved(text) {
  const rows = [];
  const depItems = [];
  const targetItems = [];
  const hygieneItems = [];
  const findings = [];
  const obj = JSON.parse(text);
  const pins = Array.isArray(obj.pins) ? obj.pins : (obj.object && Array.isArray(obj.object.pins) ? obj.object.pins : []);

  for (let i = 0; i < pins.length; i += 1) {
    const p = pins[i];
    const name = p.identity || p.package || `pin-${i + 1}`;
    const loc = p.location || p.repositoryURL || '';
    const st = p.state || {};
    const ver = st.version || (st.branch ? `branch:${st.branch}` : (st.revision ? st.revision.slice(0, 10) : 'unknown'));
    const row = {
      index: rows.length + 1,
      line: i + 1,
      name,
      scope: `v${obj.version || 2}`,
      kind: 'package',
      badge: 'PIN',
      value: `${ver} (${loc})`,
      security: 'ok',
      risk: 'ok',
      errorCount: 0,
      warningCount: 0,
      raw: JSON.stringify(p),
      findings: [],
      attrs: { identity: name, location: loc, version: st.version || '', branch: st.branch || '', revision: st.revision || '' },
    };
    if (/^http:\/\//i.test(loc)) {
      addFinding(findings, row, { line: i + 1, severity: 'error', rule: 'resolved.http-url', target: name, message: `Resolved pin "${name}" uses insecure http:// URL (${loc}).` });
      hygieneItems.push({ line: i + 1, check: 'http-source', target: name, status: 'error', detail: loc });
    }
    if (st.branch && !st.version) {
      addFinding(findings, row, { line: i + 1, severity: 'warning', rule: 'resolved.branch-pin', target: name, message: `Resolved pin "${name}" is pinned to branch "${st.branch}" rather than a release version.` });
    }
    rows.push(row);
    depItems.push({ line: i + 1, scope: 'Package.resolved', name, version: ver, source: loc, status: row.risk, detail: row.findings[0] ? row.findings[0].message : `Revision ${(st.revision || '').slice(0, 10)}` });
  }
  return { rows, depItems, targetItems, hygieneItems, findings };
}

function parsePodfile(text) {
  const rows = [];
  const depItems = [];
  const targetItems = [];
  const hygieneItems = [];
  const findings = [];
  const lines = text.split(/\r?\n/);
  let currentTarget = 'global';

  const pushRow = (r) => {
    const row = {
      index: rows.length + 1,
      line: r.line || 1,
      name: r.name || '',
      scope: r.scope || currentTarget,
      kind: r.kind || 'setting',
      value: r.value || '',
      badge: r.badge || 'POD',
      security: 'ok',
      risk: 'ok',
      errorCount: 0,
      warningCount: 0,
      raw: r.raw || '',
      findings: [],
      attrs: r.attrs || {},
    };
    rows.push(row);
    return row;
  };

  for (let i = 0; i < lines.length; i += 1) {
    const raw = lines[i];
    const trimmed = raw.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    const ln = i + 1;

    const platM = /^platform\s+:(\w+)\s*,\s*['"]([^'"]+)['"]/.exec(trimmed);
    if (platM) {
      const row = pushRow({ line: ln, name: platM[1], scope: 'platform', kind: 'target', badge: 'PLAT', value: `>= ${platM[2]}`, raw, attrs: { platform: platM[1], minVersion: platM[2] } });
      const maj = parseInt(platM[2].split('.')[0], 10);
      if ((platM[1] === 'ios' && maj < 13) || (platM[1] === 'osx' && maj < 11)) {
        addFinding(findings, row, { line: ln, severity: 'warning', rule: 'podfile.old-platform', target: platM[1], message: `Podfile platform :${platM[1]} "${platM[2]}" is outdated.` });
        hygieneItems.push({ line: ln, check: 'platform-target', target: `${platM[1]} ${platM[2]}`, status: 'warning', detail: 'Outdated platform target.' });
      }
      targetItems.push({ line: ln, group: 'platform', name: platM[1], target: `>= ${platM[2]}`, status: row.risk, detail: 'CocoaPods platform target.' });
      continue;
    }

    const srcM = /^source\s+['"]([^'"]+)['"]/.exec(trimmed);
    if (srcM) {
      const url = srcM[1];
      const row = pushRow({ line: ln, name: 'source', scope: 'specs', kind: 'hygiene', badge: 'SRC', value: url, raw, attrs: { source: url } });
      if (/^http:\/\//i.test(url)) {
        addFinding(findings, row, { line: ln, severity: 'error', rule: 'podfile.http-source', target: 'source', message: `Insecure http:// CocoaPods source URL (${url}).` });
        hygieneItems.push({ line: ln, check: 'http-source', target: url, status: 'error', detail: 'Use HTTPS spec repo.' });
      } else if (/github\.com\/CocoaPods\/Specs/i.test(url)) {
        addFinding(findings, row, { line: ln, severity: 'warning', rule: 'podfile.legacy-master-specs', target: 'source', message: 'Legacy GitHub Specs repo detected; prefer CocoaPods CDN (https://cdn.cocoapods.org/).' });
        hygieneItems.push({ line: ln, check: 'specs-cdn', target: url, status: 'warning', detail: 'Prefer https://cdn.cocoapods.org/.' });
      }
      continue;
    }

    if (/^inhibit_all_warnings!/.test(trimmed)) {
      const row = pushRow({ line: ln, name: 'inhibit_all_warnings!', scope: currentTarget, kind: 'hygiene', badge: 'WARN', value: 'global', raw, attrs: {} });
      addFinding(findings, row, { line: ln, severity: 'warning', rule: 'podfile.inhibit-warnings', target: 'inhibit_all_warnings!', message: 'inhibit_all_warnings! hides compiler security and deprecation warnings across all pods.' });
      hygieneItems.push({ line: ln, check: 'inhibit-warnings', target: currentTarget, status: 'warning', detail: 'Compiler warnings globally suppressed.' });
      continue;
    }

    const tgtM = /^target\s+['"]([^'"]+)['"]\s+do/.exec(trimmed);
    if (tgtM) {
      currentTarget = tgtM[1];
      pushRow({ line: ln, name: currentTarget, scope: 'target', kind: 'target', badge: 'TGT', value: 'CocoaPods target', raw, attrs: { target: currentTarget } });
      targetItems.push({ line: ln, group: 'pod target', name: currentTarget, target: 'Podfile target', status: 'ok', detail: 'Xcode target block.' });
      continue;
    }

    const podM = /^pod\s+['"]([^'"]+)['"](.*)$/.exec(trimmed);
    if (podM) {
      const podName = podM[1];
      const rest = podM[2] || '';
      const verM = /,\s*['"]([^'"]+)['"]/.exec(rest);
      const gitM = /:git\s*=>\s*['"]([^'"]+)['"]/.exec(rest);
      const branchM = /:branch\s*=>\s*['"]([^'"]+)['"]/.exec(rest);
      const pathM = /:path\s*=>\s*['"]([^'"]+)['"]/.exec(rest);
      const version = verM ? verM[1] : (branchM ? `branch:${branchM[1]}` : (pathM ? `path:${pathM[1]}` : (gitM ? 'git' : 'unpinned')));
      const source = gitM ? gitM[1] : (pathM ? `path:${pathM[1]}` : 'CocoaPods');
      const row = pushRow({ line: ln, name: podName, scope: currentTarget, kind: 'package', badge: 'POD', value: `${version} (${source})`, raw, attrs: { pod: podName, version, target: currentTarget, source } });
      if (gitM && /^http:\/\//i.test(gitM[1])) {
        addFinding(findings, row, { line: ln, severity: 'error', rule: 'podfile.http-git', target: podName, message: `Pod "${podName}" uses insecure http:// git URL (${gitM[1]}).` });
        hygieneItems.push({ line: ln, check: 'http-git', target: podName, status: 'error', detail: gitM[1] });
      }
      if (branchM) {
        addFinding(findings, row, { line: ln, severity: 'warning', rule: 'podfile.unpinned-branch', target: podName, message: `Pod "${podName}" tracks floating branch "${branchM[1]}".` });
        hygieneItems.push({ line: ln, check: 'unpinned-branch', target: podName, status: 'warning', detail: `Tracks branch ${branchM[1]}.` });
      }
      if (!verM && !gitM && !pathM) {
        addFinding(findings, row, { line: ln, severity: 'warning', rule: 'podfile.unpinned-version', target: podName, message: `Pod "${podName}" has no version constraint.` });
      }
      if (pathM) {
        addFinding(findings, row, { line: ln, severity: 'warning', rule: 'podfile.local-path', target: podName, message: `Pod "${podName}" uses local :path "${pathM[1]}".` });
      }
      depItems.push({ line: ln, scope: currentTarget, name: podName, version, source, status: row.risk, detail: row.findings[0] ? row.findings[0].message : 'Pinned CocoaPod.' });
    }
  }

  return { rows, depItems, targetItems, hygieneItems, findings };
}

function parsePodfileLock(text) {
  const rows = [];
  const depItems = [];
  const targetItems = [];
  const hygieneItems = [];
  const findings = [];
  const lines = text.split(/\r?\n/);
  let section = '';

  for (let i = 0; i < lines.length; i += 1) {
    const raw = lines[i];
    const ln = i + 1;
    if (/^[A-Z ]+:/.test(raw)) {
      section = raw.split(':')[0].trim();
      if (section === 'COCOAPODS') {
        const ver = raw.split(':')[1].trim();
        rows.push({ index: rows.length + 1, line: ln, name: 'COCOAPODS', scope: 'lockfile', kind: 'setting', badge: 'VER', value: ver, security: 'ok', risk: 'ok', errorCount: 0, warningCount: 0, raw, findings: [], attrs: { cocoapodsVersion: ver } });
      }
      continue;
    }
    if (section === 'PODS') {
      const m = /^  - ([^\s(]+)\s+\(([^)]+)\)/.exec(raw);
      if (m) {
        const row = { index: rows.length + 1, line: ln, name: m[1], scope: 'PODS', kind: 'package', badge: 'LOCK', value: m[2], security: 'ok', risk: 'ok', errorCount: 0, warningCount: 0, raw, findings: [], attrs: { pod: m[1], version: m[2] } };
        rows.push(row);
        depItems.push({ line: ln, scope: 'Podfile.lock', name: m[1], version: m[2], source: 'PODS', status: 'ok', detail: 'Locked CocoaPod version.' });
      }
    } else if (section === 'SPEC REPOS') {
      const m = /^  (\S+):$/.exec(raw);
      if (m && /^http:\/\//i.test(m[1])) {
        const row = { index: rows.length + 1, line: ln, name: 'SPEC REPO', scope: 'SPEC REPOS', kind: 'hygiene', badge: 'SRC', value: m[1], security: 'ok', risk: 'ok', errorCount: 0, warningCount: 0, raw, findings: [], attrs: { repo: m[1] } };
        addFinding(findings, row, { line: ln, severity: 'error', rule: 'podlock.http-spec-repo', target: m[1], message: `Locked spec repo uses insecure http:// URL (${m[1]}).` });
        hygieneItems.push({ line: ln, check: 'http-spec-repo', target: m[1], status: 'error', detail: 'Insecure spec repo URL.' });
        rows.push(row);
      }
    }
  }
  hygieneItems.push({ line: 1, check: 'podfile-lock', target: `${depItems.length} pods`, status: findings.some((f) => f.severity === 'error') ? 'error' : 'ok', detail: `Parsed ${depItems.length} locked pods.` });
  return { rows, depItems, targetItems, hygieneItems, findings };
}

function parseSwiftConfig(input, fileName = 'Package.swift') {
  const text = Buffer.isBuffer(input) ? input.toString('utf8') : String(input || '');
  if (!text.trim()) throw new Error(`File "${fileName}" is empty.`);
  const format = detectFormat(fileName, text);
  const totalLines = text.split(/\r?\n/).length;

  let res;
  if (format === 'Swift Package Manifest') res = parsePackageSwift(text);
  else if (format === 'Swift Package Resolved') res = parsePackageResolved(text);
  else if (format === 'CocoaPods Podfile') res = parsePodfile(text);
  else res = parsePodfileLock(text);

  const findingErrors = res.findings.filter((f) => f.severity === 'error').length;
  const findingWarnings = res.findings.filter((f) => f.severity === 'warning').length;

  return {
    meta: { format, fileName },
    totalLines,
    rows: res.rows,
    depItems: res.depItems,
    targetItems: res.targetItems,
    hygieneItems: res.hygieneItems,
    findings: res.findings,
    stats: {
      rowCount: res.rows.length,
      depCount: res.depItems.length,
      targetCount: res.targetItems.length,
      hygieneCount: res.hygieneItems.length,
      findingErrors,
      findingWarnings,
    },
  };
}

function buildAuditMarkdown(entries) {
  const out = ['# Swift SPM & CocoaPods Hygiene Audit', ''];
  let totalErrors = 0;
  let totalWarnings = 0;
  for (const e of entries) {
    totalErrors += e.parsed.stats.findingErrors;
    totalWarnings += e.parsed.stats.findingWarnings;
  }
  out.push(`- **Files scanned:** ${entries.length}`);
  out.push(`- **Errors:** ${totalErrors}`);
  out.push(`- **Warnings:** ${totalWarnings}`, '');
  for (const e of entries) {
    const p = e.parsed;
    out.push(`## ${e.fileName} (${p.meta.format})`, '');
    out.push(`- Entries: ${p.stats.rowCount} | Dependencies: ${p.stats.depCount} | Targets & Platforms: ${p.stats.targetCount} | Errors: ${p.stats.findingErrors} | Warnings: ${p.stats.findingWarnings}`, '');
    if (p.findings.length) {
      out.push('| Line | Severity | Rule | Target | Message |', '| ---: | --- | --- | --- | --- |');
      for (const f of p.findings) {
        out.push(`| ${f.line} | ${f.severity.toUpperCase()} | \`${f.rule}\` | \`${f.target}\` | ${f.message.replace(/\|/g, '\\|')} |`);
      }
      out.push('');
    } else {
      out.push('No static findings.', '');
    }
  }
  return out.join('\n');
}

function buildDiffMarkdown(leftName, left, rightName, right) {
  const out = [`# Swift Manifest Diff: ${leftName} vs ${rightName}`, ''];
  out.push('| Metric | ' + leftName + ' | ' + rightName + ' |', '| --- | ---: | ---: |');
  out.push(`| Format | ${left.meta.format} | ${right.meta.format} |`);
  out.push(`| Entries | ${left.stats.rowCount} | ${right.stats.rowCount} |`);
  out.push(`| Dependencies | ${left.stats.depCount} | ${right.stats.depCount} |`);
  out.push(`| Errors | ${left.stats.findingErrors} | ${right.stats.findingErrors} |`);
  out.push(`| Warnings | ${left.stats.findingWarnings} | ${right.stats.findingWarnings} |`, '');

  const lMap = new Map(left.depItems.map((p) => [p.name, p.version]));
  const rMap = new Map(right.depItems.map((p) => [p.name, p.version]));
  const allNames = Array.from(new Set([...lMap.keys(), ...rMap.keys()])).sort();
  out.push('## Dependency Differences', '', '| Package / Pod | Left | Right | Status |', '| --- | --- | --- | --- |');
  let changes = 0;
  for (const n of allNames) {
    const lv = lMap.get(n) || '-';
    const rv = rMap.get(n) || '-';
    if (lv !== rv) {
      const st = lv === '-' ? 'added' : rv === '-' ? 'removed' : 'changed';
      out.push(`| \`${n}\` | \`${lv}\` | \`${rv}\` | ${st} |`);
      changes += 1;
    }
  }
  if (!changes) out.push('| (none) | - | - | identical |');
  return out.join('\n') + '\n';
}

function csvEsc(v) {
  const s = String(v == null ? '' : v);
  return /[",\r\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
}

function buildInventoryCsv(parsed) {
  const lines = ['line,kind,scope,name,value,status'];
  for (const r of parsed.rows) {
    lines.push([r.line, r.kind, r.scope, r.name, r.value, r.risk].map(csvEsc).join(','));
  }
  return lines.join('\n') + '\n';
}

function buildInventoryMarkdown(parsed, fileName) {
  const out = [`# Swift Dependency Inventory: ${fileName}`, ''];
  out.push(`- **Format:** ${parsed.meta.format}`);
  out.push(`- **Total entries:** ${parsed.stats.rowCount}`);
  out.push(`- **Dependencies:** ${parsed.stats.depCount}`);
  out.push(`- **Errors / Warnings:** ${parsed.stats.findingErrors} / ${parsed.stats.findingWarnings}`, '');
  out.push('| Line | Kind | Scope | Name | Value | Status |', '| ---: | --- | --- | --- | --- | --- |');
  for (const r of parsed.rows) {
    out.push(`| ${r.line} | ${r.kind} | \`${r.scope}\` | \`${r.name}\` | \`${String(r.value).replace(/\|/g, '\\|')}\` | ${r.risk} |`);
  }
  return out.join('\n') + '\n';
}

module.exports = {
  parseSwiftConfig,
  detectFormat,
  buildAuditMarkdown,
  buildDiffMarkdown,
  buildInventoryCsv,
  buildInventoryMarkdown,
};
