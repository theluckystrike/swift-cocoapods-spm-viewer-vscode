# Swift SPM & CocoaPods Viewer for VS Code

Inspect `Package.swift`, `Package.resolved`, `Podfile` and `Podfile.lock` files in VS Code on macOS, Linux or Windows without running `swift`, `xcodebuild` or `pod`. iOS and macOS repositories often accumulate unpinned `branch:` dependencies, insecure `http://` package or binaryTarget URLs, local `:path` overrides, legacy CocoaPods master specs sources, or outdated deployment targets. This extension parses those manifests statically in plain JavaScript with zero network or subprocess calls.

![Swift SPM & CocoaPods Viewer showing SPM dependencies, platform targets and source hygiene findings](images/screenshot.png)

## What it opens

- `Package.swift`: `swift-tools-version`, package name, `platforms` (iOS, macOS, tvOS, watchOS, visionOS minimum versions), `products`, `.package(...)` dependencies (`from:`, `exact:`, `branch:`, `revision:`, `path:`), and `targets` (regular, test, binaryTarget, plugin).
- `Package.resolved`: v1, v2 and v3 JSON pins with identity, source URL, pinned version, branch, and commit SHA.
- `Podfile`: `platform` deployment target, `source` URLs, `use_frameworks!`, `target` blocks, and `pod` entries (version pins, `:git`, `:branch`, `:path`, `:http`, `:configurations`).
- `Podfile.lock`: locked `PODS` versions and transitive tree, `DEPENDENCIES`, `EXTERNAL SOURCES`, `SPEC REPOS`, `SPEC CHECKSUMS`, and `COCOAPODS` version.
- Any matching file via the Command Palette or Explorer context menu, with nothing to install and zero cloud or CLI calls.

## The free part

- Summary bar: shows format (`Swift Package Manifest`, `Swift Package Resolved`, `CocoaPods Podfile`, or `CocoaPods Lockfile`), line count, total entries, dependencies, targets and platforms, hygiene checks, and static findings.
- Entries table: lists every SPM package, CocoaPod, product, target, platform requirement, or spec source with scope, value, and finding status.
- Dependencies view: compares package URLs, version constraints, locked revisions, and pin status on one screen.
- Targets & Platforms view: lists iOS/macOS minimum deployment targets, products, and Podfile targets side by side.
- Source Hygiene view: flags `http://` package or binaryTarget URLs, unpinned `branch:` dependencies, `binaryTarget` without checksum, local `path:` overrides, legacy CocoaPods master specs repos, `inhibit_all_warnings!`, and outdated iOS/macOS targets.

## The Pro tools, with 1 free try

Pro adds the audit, diff and export steps: generate a Markdown dependency and source hygiene audit for one file or a folder, compare two Swift or CocoaPods manifests in Markdown, or export Markdown and CSV inventories locally. Your first try of each Pro tool is free. Zovo Pro is USD 19 once, and the team licence is USD 59.

## Why not plain text

Multi-target iOS and macOS apps mix `Package.swift`, `Package.resolved`, `Podfile` and `Podfile.lock`, making it easy to miss a floating `branch: "main"` pin, an `http://` binaryTarget URL, or an old deployment target. A local inspector puts the dependencies, targets and static findings in one table.

## More tools by Zovo

See full docs and install options at [vscode.zovo.one/extensions/zovo-swift-cocoapods-spm-viewer/](https://vscode.zovo.one/extensions/zovo-swift-cocoapods-spm-viewer/), browse all Zovo VS Code extensions at [vscode.zovo.one](https://vscode.zovo.one/), or explore [Zovo Pro](https://vscode.zovo.one/pro/).
