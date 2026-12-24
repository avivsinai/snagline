# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/),
and this project adheres to [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Fixed
- `scripts/release.sh` keeps the older version sections of `CHANGELOG.md` instead of deleting them on each release. The lost 0.1.4 section is restored.

## [0.1.6] - 2026-12-12
### Changed
- Refresh the shipped JetStream client dependencies: `nats.go` 1.55.0, `nkeys` 0.4.17, `compress` 1.20.4, and `x/sys` 0.50.0. ([#39](https://github.com/avivsinai/snagline/pull/39))
- Update embedded NATS Server integration-test fixtures to 2.14.10. Snagline still connects to an operator-managed JetStream broker; the broker is not bundled in release artifacts. ([#39](https://github.com/avivsinai/snagline/pull/39))

### Documentation
- Document installing Linux amd64 release binaries and checking archive hashes. ([#38](https://github.com/avivsinai/snagline/pull/38))

## [0.1.5] - 2026-10-25
### Changed
- The release workflow follows the repo release standard: a `chore(release): vX.Y.Z` commit on main triggers tag creation (release App) and the full build/attest/publish pipeline.
### Fixed
- CI pins setup-python to the 3.12 minor (the ubuntu-26.04 runner image dropped 3.12.8).


## [0.1.4] - 2026-10-22
### Security
- Go 1.26.10 toolchain and dependency vulnerability bumps (PRs #28, #29, #30).
