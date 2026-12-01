# Changelog

All notable changes will be documented in this file. The project follows Semantic Versioning.

## [Unreleased]

## [0.6.0] - 2026-12-01

### Added

- Preview or remove resolved adoption-baseline entries with `baseline prune` and `--write`,
  preserving active entries and keeping newly detected findings subject to the normal checks.
- Opt-in Node.js major version contracts for dedicated version files, official Node.js Docker
  images, and GitHub Actions. Required source coverage is visible in `doctor --strict`.
- Opt-in stale-baseline failures in the CLI and GitHub Action, with baseline counts and policy
  status in JSON and workflow summaries.

### Changed

- Pinned the documented Action to an immutable `v0.6.0` release source commit.

### Security

- Updated development and build validation dependencies to `cryptography 50.0.0`,
  `certifi 2026.10.19`, and `urllib3 2.8.0`.

## [0.5.1] - 2026-08-03

### Changed

- Updated the pinned PyPI Trusted Publishing action from `v1.14.1` to `v1.14.2`,
  bringing Twine 7 and refreshed Sigstore publishing dependencies to the release path.
- Updated Ruff from `0.16.0` to `0.16.1` for development and release validation.
- Pinned the documented Action to an immutable `v0.5.1` release source commit.

## [0.5.0] - 2026-08-01

### Added

- Deterministic `init --detect` configuration generation and `doctor --strict` coverage gates for
  empty effective scanners and missing required Java declarations.
- A backward-compatible Action `strict` input that runs the same bounded strict diagnosis before
  the contract check, preventing empty configured coverage from passing a required workflow gate.
- Strict coverage diagnosis in both continuous-integration and release validation workflows.
- Java-major declarations from Maven compiler properties/configuration, Gradle
  `sourceCompatibility`/`targetCompatibility`, and `.java-version` files.
- An experimental, explicitly selected installed parser-plugin API with a bounded repository view,
  namespaced rules, validated evidence, and adoption-baseline scope binding.
- A complete GitHub installation checklist and fork-safe SARIF upload to GitHub Code Scanning.
- Licensed, immutable upstream-syntax fixtures covering Spring, Node, Python, and Kubernetes forms,
  with deterministic offline provenance and performance regression coverage. Spring, Kubernetes,
  and Maven forms exercise built-in scanners; Node and Python pin the unsupported detection boundary.
- Aggregate environment-scan limits for input bytes, occurrences, findings, related locations, and
  encoded report evidence.

### Changed

- Extended the default Java scan scope with Maven POM and `.java-version` patterns. Existing
  version-enabled adoption baselines intentionally require review and regeneration because their
  scan scope changed.
- Avoided Spring environment false positives when a placeholder is backed by a same-file static
  top-level YAML or `.properties` assignment; self-references and undefined placeholders remain
  consumers.
- Kept the 10,000-occurrence performance regression gate while allowing bounded hosted-runner CPU
  variance under coverage tracing.
- Pinned the documented Action to an immutable `v0.5.0` release source commit.

### Security

- Kept plugin configuration data-only: installed code runs only after explicit CLI selection,
  unexpected load/scan exceptions are redacted, and malformed or unbounded evidence fails closed.
- Isolated CLI and selected-plugin imports from working-tree, scan-root, and `PYTHONPATH` module
  shadows, including preloaded and parent-visible entry-point targets, before plugin execution.
- Documented that an explicitly selected in-process plugin controls its evidence text and can access
  the process, filesystem, environment, and network; built-in no-network and secret-redaction
  guarantees do not sandbox third-party code.
- Bounded aggregate environment evidence before report construction and omitted excess related
  locations deterministically without exposing configuration values.
- Bounded aggregate Java-version input, declarations, findings, related locations, and encoded
  evidence; Maven XML rejects DTDs, unsafe source-location ambiguity, excessive depth, and
  excessive element counts before reporting.
- Limited Code Scanning writes to pushes and same-repository pull requests while retaining a
  read-only scan and SARIF artifact for fork pull requests.
- Failed closed before emitting SARIF beyond GitHub Code Scanning's 25,000-result or 10 MiB
  compressed-file ingestion limits, with stable rule metadata independent of finding evidence.

## [0.4.0] - 2026-07-31

### Added

- A `doctor` command with text and JSON diagnostics for effective scanner state, rule severity,
  source coverage, ignored files, empty ranges, and adoption-baseline compatibility.
- Opt-in Java major-version contracts across Gradle toolchains, Dockerfiles, Compose images,
  `actions/setup-java`, and structured Markdown declarations.
- `VER001`, `VER002`, and `VER003` findings for mismatches, dynamic declarations, and missing
  required source declarations.
- A `no-versions` CLI and GitHub Action switch whose state is bound to adoption-baseline scope.
- Offline compatibility fixtures informed by three public repository layouts, with pinned
  source commits, license provenance, and deterministic mutation coverage.
- A documented security and validation gate for a future explicitly selected parser plugin API.
- A versioned Draft 2020-12 configuration JSON Schema with strict keys, runtime-aligned defaults,
  path and severity validation, and a YAML Language Server modeline in generated configurations.
- Rule-level reference documentation for every environment, traceability, and Java finding,
  including exact supported syntax, non-detection boundaries, privacy, and baseline identity.

### Changed

- Updated the documented stable Action pin to an immutable `v0.4.0` release source commit.
- Added a guarded manual publishing path that validates `main`, creates an annotated tag, and then
  reuses the same PyPI, provenance, and GitHub Release gates as tag-push releases.

### Security

- Kept version contracts disabled unless explicitly configured, preserving existing v0.3 scan and
  baseline behavior.
- Bounded version evidence and repository-contained reads, rejected malformed configured YAML, and
  omitted unresolved expression contents from findings.
- Bounded YAML alias traversal, Docker `ARG` expansion, declaration counts, and repeated version
  file reads; escaped control characters in CLI diagnostics before writing workflow logs.

## [0.3.0] - 2026-07-29

### Added

- Privacy-preserving adoption baselines that snapshot existing findings and gate only new drift.
- An optional `baseline` GitHub Action input with filtered annotations, reports, and outputs.

### Changed

- Updated the documented stable Action pin to an immutable `v0.3.0` release source commit.

### Security

- Bound baselines to the effective scan scope and reject malformed, oversized, duplicate, or
  symlinked baseline files without retaining variable names, requirement identifiers, messages,
  or source paths.
- Gave opaque custom-pattern findings stable private identities so a new identifier cannot inherit
  an accepted display ordinal.
- Published new baseline files with atomic no-clobber semantics unless replacement is explicitly
  requested with `--force`.

## [0.2.0] - 2026-07-29

### Added

- Agent-oriented repository guidance and a safe usage-question issue form.
- Marketplace discovery badge and a complete copy-ready GitHub Actions workflow.
- Native GitHub annotations, Step Summary feedback, and reusable Action outputs.

### Changed

- Updated the documented Action pin to the exact `v0.1.1` tag commit.
- Made version prompts in issue forms resilient to future releases.
- Hardened Markdown and workflow-command rendering against untrusted finding content.

## [0.1.1] - 2026-07-29

### Added

- Passing and intentionally drifting ticket-service examples with regression coverage.
- Open-source community conduct guidance and package, CI, Python, and license badges.

### Changed

- Documented GitHub Action usage with an immutable release commit SHA and every supported input.
- Made contribution and license links render correctly outside GitHub.

## [0.1.0] - 2026-07-29

### Added

- Environment contract comparison across dotenv, Compose, Kubernetes, Actions, and Spring files.
- Requirement ID traceability across Markdown, OpenAPI, and test sources.
- Text, JSON, Markdown, and SARIF reports.
- Composite GitHub Action and an Apache-2.0 contribution baseline.
- Git Flow release branches, PyPI Trusted Publishing automation, and immutable workflow pins.
- Staged rule severities and definition-only requirement membership.
- Bounded, repository-contained file access and fail-closed YAML parsing.
- ReDoS and identifier-output protections for custom traceability patterns.
- Descriptor-relative file access that resists symlink-swap races.

### Changed

- Renamed the pre-alpha project, package, CLI, configuration file, and Action from `RepoTruth` to
  `RepoInvariant` before the first public release.
- Compose contracts now track host-side interpolation sources instead of container target names.
- GitHub Actions contracts now track `secrets.*` and `vars.*` sources, not literal `env` keys.
- Empty dotenv assignments are treated as unspecified defaults unless explicitly quoted.
- Custom traceability matches use opaque report labels and one aggregate regex time budget.
