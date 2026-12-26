# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/),
and this project adheres to [Semantic Versioning](https://semver.org/).

## [Unreleased]
### Fixed
- An expired case no longer blocks `snagline-edge` when the signing key of its edge expired too. Control now answers 410 (`gone`) and not 422, and the edge records the delivery as `case_expired`. Before, the edge stopped at that delivery until the registry expired.
- `snagline-edge` logs a delivery rejected with `route_mismatch` (delivery sequence and reason only), like its other permanent rejections. The store is encrypted, so the rejection was invisible to an operator.

## [0.2.0] - 2026-12-26
### Fixed
- `snagline-case` now prints one JSON line with a fixed code for each failure. Before, it exited 1 with no output. When control is unavailable, `open` and `retry` report `case_pending` with the case ID and the retry command, and exit with code 3.
- A case that control definitely rejects no longer blocks its case ID: a new `open` replaces it. Before, each later `open` failed.
- Retrying a case that the authority already accepted now succeeds. Before, `snagline-case retry`, and an `open` whose first response was lost, reported a rejection for a live case.
- `snagline-edge` and `snagline-delivery` now reconnect to NATS after an outage of any length. Before, they gave up after 60 attempts (about two minutes) and needed a restart.
- `snagline-edge` waits one second after a failed JetStream fetch. Before, a closed connection made it use a full CPU core and flood the log.
- `snagline-buzz-projector` publishes every waiting case after an outage of any length in which Buzz answers no query. Before, an outage of about 15 minutes permanently dropped case notifications.
- One event that a healthy Buzz relay refuses no longer blocks all later cases. The projector now parks it after its retry budget, as documented.
- `snagline-edge` recovers a backlog of large envelopes. Before, a reconciliation page above 1 MiB failed on each try and stopped the edge from starting.
- `snagline-edge` catches up after downtime with about a third of the control requests: it verifies each delivery from the page that it already read, and fetches a registry once instead of once per delivery.
- An idle `snagline-edge` stays ready. Before, each 30-second authority check marked it as not reconciled and wrote to its database twice, and a slow or failed control request left it not ready until a later check.
- A late `retry` no longer reports `case_rejected` for a case that the authority accepted when the first answer was lost. The edge asks the authority first, so a new `open` cannot sign a second case under the same ID.
- `snagline-edge` starts without JetStream. It serves its local API, delivers by authority reconciliation about every 30 seconds, and connects in the background. `/readyz` stays `not_ready` until live delivery works, and the log says if JetStream refused the TLS or credential configuration. Before, a broker outage stopped the edge at startup.
- `scripts/release.sh` keeps the older version sections of `CHANGELOG.md` instead of deleting them on each release. The lost 0.1.4 section is restored.
- A failed release run no longer uses up its version. The workflow creates the remote tag only after all tests and builds pass, and a rerun accepts a tag that is already on the release commit.
- `snagline-edge` logs that JetStream refused the TLS configuration when the broker offers no TLS. Before, it reported this configuration fault as an outage.
- One expired case no longer blocks `snagline-edge`. The edge records the delivery, and advice for that case, as rejected with the reason `case_expired`, writes its sequence to the log, and continues. Before, reconciliation stopped at that delivery on each try, and a restarted edge did not start.
- `snagline-edge` connects to NATS again, with the current credential file, after the broker refuses its credential twice. `snagline-delivery` exits with an error in that case, so its supervisor can restart it. Before, both kept running on a connection that the NATS client had closed for good, and `snagline-delivery` used up the attempts of the waiting rows.
- One event that always fails in Buzz, for example with a 5xx, no longer blocks all later cases. After 20 failures while Buzz still answers queries, counted at most once every three minutes (about one hour in total), the projector parks the event. Time in which Buzz answers no query does not count. It logs the sequence and envelope ID of each record that it parks. If Buzz answers queries but fails every post for longer than about one hour, the projector parks about one waiting case per hour, and it does not post a parked case after Buzz recovers.
- `claude plugin update` now delivers changes to the Snagline skill. Before, a fixed version in `.claude-plugin/plugin.json` made each later version look already installed.

### Changed
- The edge local API no longer answers every failed open with `422 case_rejected`. It uses `503 case_pending`, `409 already_pending`, `409 already_accepted`, `422 case_not_saved`, and `422 case_rejected` with a `reason` only for a control rejection. The retry route uses the same codes in place of `retry_rejected`.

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
