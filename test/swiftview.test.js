'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const path = require('path');
const {
  parseSwiftConfig,
  buildAuditMarkdown,
  buildDiffMarkdown,
  buildInventoryCsv,
  buildInventoryMarkdown,
} = require('../src/swiftview');
const { SwiftViewModel } = require('../src/view');
const { editorHtml, csp } = require('../src/html');

const samplePkg = fs.readFileSync(path.join(__dirname, '..', 'samples', 'Package.swift'), 'utf8');
const samplePod = fs.readFileSync(path.join(__dirname, '..', 'samples', 'Podfile'), 'utf8');

test('parses Package.swift dependencies, platforms, targets and hygiene findings', () => {
  const parsed = parseSwiftConfig(samplePkg, 'Package.swift');
  assert.equal(parsed.meta.format, 'Swift Package Manifest');
  assert.equal(parsed.stats.depCount, 3);
  assert.ok(parsed.stats.targetCount >= 4);
  assert.ok(parsed.findings.some((f) => f.rule === 'spm.http-url'));
  assert.ok(parsed.findings.some((f) => f.rule === 'spm.unpinned-branch'));
});

test('parses Package.resolved JSON v2 pins', () => {
  const resolved = JSON.stringify({
    pins: [
      { identity: 'alamofire', kind: 'remoteSourceControl', location: 'https://github.com/Alamofire/Alamofire.git', state: { version: '5.9.1', revision: 'abcdef1234567890' } },
      { identity: 'insecure-lib', kind: 'remoteSourceControl', location: 'http://git.example.com/lib.git', state: { branch: 'main', revision: 'deadbeef' } },
    ],
    version: 2,
  });
  const parsed = parseSwiftConfig(resolved, 'Package.resolved');
  assert.equal(parsed.meta.format, 'Swift Package Resolved');
  assert.equal(parsed.stats.depCount, 2);
  assert.ok(parsed.findings.some((f) => f.rule === 'resolved.http-url'));
  assert.ok(parsed.findings.some((f) => f.rule === 'resolved.branch-pin'));
});

test('parses Podfile cleanly and flags legacy source and inhibit_all_warnings!', () => {
  const clean = parseSwiftConfig(samplePod, 'Podfile');
  assert.equal(clean.meta.format, 'CocoaPods Podfile');
  assert.equal(clean.stats.findingErrors, 0);
  assert.equal(clean.stats.depCount, 4);

  const risky = `source 'https://github.com/CocoaPods/Specs.git'
platform :ios, '11.0'
inhibit_all_warnings!
target 'App' do
  pod 'LegacyKit', :git => 'http://git.example.com/legacy.git', :branch => 'develop'
end
`;
  const parsed = parseSwiftConfig(risky, 'Podfile');
  assert.ok(parsed.findings.some((f) => f.rule === 'podfile.legacy-master-specs'));
  assert.ok(parsed.findings.some((f) => f.rule === 'podfile.old-platform'));
  assert.ok(parsed.findings.some((f) => f.rule === 'podfile.inhibit-warnings'));
  assert.ok(parsed.findings.some((f) => f.rule === 'podfile.http-git'));
  assert.ok(parsed.findings.some((f) => f.rule === 'podfile.unpinned-branch'));
});

test('parses Podfile.lock pods and spec repos', () => {
  const lock = `PODS:
  - Alamofire (5.9.1)
  - Kingfisher (7.11.0)

SPEC REPOS:
  http://specs.internal.local:
    - InternalPod

COCOAPODS: 1.15.2
`;
  const parsed = parseSwiftConfig(lock, 'Podfile.lock');
  assert.equal(parsed.meta.format, 'CocoaPods Lockfile');
  assert.equal(parsed.stats.depCount, 2);
  assert.ok(parsed.findings.some((f) => f.rule === 'podlock.http-spec-repo'));
});

test('view model filters by kind, text, and findings', () => {
  const parsed = parseSwiftConfig(samplePkg, 'Package.swift');
  const vm = new SwiftViewModel(parsed, 'Package.swift', samplePkg.length);
  assert.equal(vm.totalCount(), parsed.rows.length);
  assert.ok(vm.setFilter({ kind: 'findings' }) >= 1);
  assert.ok(vm.setFilter({ text: 'alamofire' }) >= 1);
  assert.ok(vm.detail(1).name);
});

test('builds audit, diff, CSV and Markdown inventories', () => {
  const p1 = parseSwiftConfig(samplePkg, 'Package.swift');
  const p2 = parseSwiftConfig(samplePod, 'Podfile');
  const audit = buildAuditMarkdown([{ fileName: 'Package.swift', parsed: p1 }]);
  const diff = buildDiffMarkdown('Package.swift', p1, 'Podfile', p2);
  const csv = buildInventoryCsv(p1);
  const md = buildInventoryMarkdown(p1, 'Package.swift');
  assert.ok(audit.includes('Swift SPM & CocoaPods Hygiene Audit'));
  assert.ok(diff.includes('Dependency Differences'));
  assert.ok(csv.includes('line,kind,scope,name,value,status'));
  assert.ok(md.includes('Swift Dependency Inventory: Package.swift'));
});

test('editorHtml emits strict CSP with nonce', () => {
  const html = editorHtml({ cspSource: 'vscode-webview://x', script: 'a.js', styleUri: 'a.css', title: 'Package.swift', nonce: 'xyz789' });
  assert.ok(html.includes(csp('vscode-webview://x', 'xyz789')));
  assert.ok(html.includes('nonce="xyz789"'));
});
