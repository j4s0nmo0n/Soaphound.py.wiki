# Soaphound.py Wiki

**Soaphound.py** is an ADWS-first offensive toolkit for Active Directory written in Python. It talks to the DC through the Active Directory Web Services endpoint on `tcp/9389` (and HTTPS for AD CS enrollment), with no reliance on LDAP or DCOM.

The project started as a port of FalconForce's SoapHound .NET BloodHound ingestor and has grown into a general-purpose ADWS toolbox:

- BloodHound collection over ADWS with `Default` or `Stealth` presets
- AD CS discovery, enrollment and ESC chains over SOAP (MS-XCEP + MS-WSTEP, no DCOM)
- BadSuccessor orchestration via three authored WS-Transfer `Put` writes
- MS-ADCAP TopologyManagement primitives (RSAT PowerShell equivalents from Linux)
- Trust auditing with Sandker's trustAttributes decoding and Almond's reversibility checks
- Privilege rights auditing against SYSVOL assignments with Potato-family precondition detection

## Documentation

### Getting Started
- [Installation](Installation)
- [Quick Start](Quick-Start)

### Collection
- [BloodHound Ingestion](BloodHound-Ingestion)
- [Collection Presets](Collection-Presets)
- [Output Format](Output-Format)

### Primitives
- [AD CS Enumeration - `--cert-find`](AD-CS-Enumeration)
- [AD CS Enrollment - `--enroll-ws`, `--list-policies-ws`](AD-CS-Enrollment)
- [MS-ADCAP TopologyManagement - `--adcap-*`](MS-ADCAP)
- [BadSuccessor Orchestrator - `--badsuccessor`](BadSuccessor)
- [Trust Audit - `--trust-audit`](Trust-Audit)
- [Privilege Rights Audit - `--priv-rights-audit`](Privilege-Rights-Audit)

### Attack Playbooks
- [ESC4 via Full SOAP](Playbook-ESC4)
- [BadSuccessor via ADWS Writes](Playbook-BadSuccessor)

### Defender's Corner
- [Detection & Hunting Tips](Detection)

### Project
- [Changelog](Changelog)
- [Contributing](Contributing)

## Why ADWS?

ADWS is historically underrepresented in open-source offensive tooling and in SIEM detection stacks. Soaphound.py exists to document what is reachable from an attacker's Linux host when the only Microsoft management port exposed on a DC is `tcp/9389` - and, by consequence, what defenders should expect in their telemetry.

### Conference Talks
- [Hackfest 2026 — Reconnaissance AD depuis Linux](Hackfest-2026-Talk)

## Credits

- Original SoapHound .NET ingestor - [FalconForce](https://github.com/FalconForceTeam/SOAPHound)
- MS-NMF / MS-NNS internals and WSTEP primitives - inspired by Logan Goins' [SOAPy](https://github.com/logangoins/SOAPy)
- ADWS collection methodology - SpecterOps / FalconForce prior work
