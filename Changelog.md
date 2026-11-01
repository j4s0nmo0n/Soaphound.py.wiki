# Changelog

Format note: this page summarises user-facing changes per tagged release. Granular commit-level history lives in [`CHANGELOG.md`](https://github.com/j4s0nmo0n/Soaphound.py/blob/main/CHANGELOG.md) at the repository root, which follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/). Versions are listed newest first.

## Unreleased

- **cli:** print total elapsed time at end of collection.
- **i18n:** translate remaining French user-facing strings to English.
- **adcs:** accept `-u/-p/--hashes` for WSTEP primitives via internal `getTGT`.
- **adcs:** add `--enroll-ws`, `--list-policies-ws`, `--user-agent`, `--auth-dc` on the `feat/cert-enroll-soap` branch.

## v1.4.1 - 2026-10-18

- **cli:** `--help` and status messages now print total elapsed time at the end of each collection run.
- **packaging:** untrack `egg-info` build artefacts and update `.gitignore`.

## v1.4.0 - 2026-10-18

- **collection:** introduce the `Stealth` preset for ADWS-strict collection on `tcp/9389` only. SMB SYSVOL and session collection are skipped. Use when `tcp/445` is unavailable or monitored.
- **collection:** deprecate `ADWSOnly` as an alias of `Stealth`. The alias is kept for one release and will be removed in `v1.5`.
- **collection:** keep `Default` as the explicit richer preset (ADWS + SMB SYSVOL).

## v1.3.2 - 2026-10-17

- **cleanup:** remove dead `TRUST_TYPE_MAP` dictionary. No API change.
- **version:** bump to 1.3.2.

## v1.3.1 - 2026-10-17

- **trust-audit:** complete trust posture classification, add `USES_AES_KEYS` flag detection, and track `SeAssignPrimaryTokenPrivilege` alongside `SeImpersonatePrivilege` for the Potato precondition.
- **adws:** implement MS-ADCAP `TopologyManagement` endpoint and three primitives (`GetADForest`, `TranslateName`, `ChangeOptionalFeature`).
- **adws:** add MS-ADCAP CustomActions primitives (`GetADForest`, `ChangeOptionalFeature`) wired to the three new CLI flags `--adcap-get-forest`, `--adcap-translate`, `--adcap-change-feature`.
- **adws:** share a single NMF Enumeration session across BloodHound-equivalent collectors. Reduces `tcp/9389` connection count from N (one per collector) to 1.
- **adws:** validate and normalize `data_type` in `ADWSConnect.put()`; a legacy `xsd:` prefix is stripped with a WARNING log.
- **encoder:** decode NBFSE inband dictionary for typed capabilities.
- **gpo:** SYSVOL `GPOChanges` collection and GPO attribute fixes.
- **cert-find:** suppress `urllib3 InsecureRequestWarning` during the web probe.

## v1.2.1 - 2026-08-20

- **packaging:** remove the `[shadowcred]` optional dependency group. `dsinternals` was declared but not imported anywhere.
- **docs:** add CHANGELOG for v1.2.1.

## v1.2.0 - 2026-08-20

- **trust-audit:** new `--trust-audit` flag producing a forest-wide human-readable audit of every AD trust reachable from the connected domain. Decodes Sandker's four `trustAttributes` dimensions and surfaces seven misconfigurations (`TRUST-01` through `TRUST-07`). Output: `<timestamp>_Soaphound_TrustsAudit.txt`.
- **trust-audit:** both sides of each trust collected independently; forest topology read from `CN=Partitions,CN=Configuration`.
- **cert-find:** `Template Name` in the human-readable report is reverted to the LDAP `cn` (aligned with Certipy). Reverses the breaking change announced in v1.1.3.

## v1.1.3 - 2026-08-19

- **cert-find:** ESC6 and ESC11 detection now works out of the box - CA registry enrichment is enabled by default. `--cert-find-skip-ca-rpc` added for opt-out.
- **cert-find:** ESC17 no longer gated on EKU; aligned with Certipy 5+.
- **cert-find:** tighten ESC2/ESC3 Target Template detection (match Certipy's EKU gating).
- **cert-find:** `Template Name` switched to `displayName` with a new `Template CN` field. **Note:** reverted in v1.2.0.
- **trusts:** `TrustType` is now derived from `trustAttributes`; external and forest trusts no longer collapse to `ParentChild`.
- **adws:** pagination pull loop retries a batch that failed to parse instead of silently truncating.
- **output:** JSON output preserves non-ASCII characters (`ensure_ascii=False`).

## v1.1.2 - 2026-08-15

<!-- TODO: expand bullets -->

## v1.1.1 - 2026-08-14

- **computers:** accept both key casings in `session_users` dict when formatting computers.
- **computers:** fix indefinite hang during AD computer enumeration.
- **schema-nc:** harden Schema NC error handling and SID cache builder.

## v1.1.0 - 2026-06-04

- **packaging:** align package name with the PyPI distribution (`soaphound-py`).
- **collection:** handle multi-domain referrals and resolve session SIDs.
- **i18n:** translate French comments to English.
- **cert-find:** emit ESC2/ESC3 Target Template remarks.
- **groups:** inject the four well-known security principal groups (`DOMAIN USERS`, `DOMAIN COMPUTERS`, `AUTHENTICATED USERS`, `EVERYONE`).
- **acl:** align ACE parsing with the `bloodhound.py` reference.

## v1.x.0 - 2026-05-01

- Initial public release line of Soaphound.py as a Python port of FalconForce's SoapHound .NET ingestor. https://github.com/j4s0nmo0n/Soaphound.py
