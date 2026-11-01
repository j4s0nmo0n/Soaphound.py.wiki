# Collection Presets

Soaphound.py exposes three preset values on `-c`. Only two are current: `Default` and `Stealth`. `ADWSOnly` is a deprecated alias kept for a release cycle and scheduled for removal in v1.5.

## Overview

| Preset | Ports touched | What ships | Use case |
|---|---|---|---|
| `Default` | `tcp/9389` (ADWS, referral follow included) + `tcp/445` (SMB SYSVOL + sessions on each target) | Full BloodHound output, GPO settings, LocalAdmins, GPP cpassword, user sessions, privilege rights | Standard pentest, AD audit, baselining |
| `Stealth` | `tcp/9389` only, including cross-NC referral follow | AD objects, trusts, ACLs — no SYSVOL-derived data | SMB blocked or monitored, blue-team-aware engagements |
| `ADWSOnly` | Same as Stealth | Same as Stealth | Backward compatibility — removed in v1.5 |

## Feature matrix

| Feature | Default | Stealth |
|---|---|---|
| Domains, Containers, OUs, Groups, Users, Computers | yes | yes |
| ACLs on every object | yes | yes |
| Trusts (forest-wide via referral) | yes | yes |
| GPO objects | yes | yes |
| GPO settings parsing (`GptTmpl.inf`, `Groups.xml`) | yes | no |
| LocalAdmins / RDP / DCOM / PSRemote membership | yes | no |
| GPP cpassword decode | yes | no |
| Tracked privilege rights to SIDs | yes | no |
| User sessions (NetSessionEnum equivalent) | yes | no |
| Fits a pure `tcp/9389` posture | no | yes |

## When to use Stealth

- The firewall between the attacker host and the DC drops `tcp/445`.
- The customer monitors SMB closely but has no AD CS / ADWS detection in place.
- You need an initial map of the forest without touching SYSVOL — a short probe before deciding where to go.
- Cross-forest reconnaissance where the referred DC lives behind a different network path.

## When to use Default

- Standard engagement scope: no reason to leave the GPO settings, GPP cpassword and session data on the table.
- You already have an SMB foothold and SMB logging is accepted into the engagement rules of engagement.
- You need to feed BloodHound every edge type (`AdminTo`, `HasSession`, `CanRDP`, `CanPSRemote`).

## Example — Stealth

~~~bash
soaphound \
  -c Stealth \
  -u alice -p 'Password123!' \
  -d corp.local \
  -dc dc01.corp.local -dc-ip 10.0.0.10 \
  -op STEALTH --output-dir /tmp/stealth-run --zip
~~~

## Example — Default

~~~bash
soaphound \
  -c Default \
  -u alice -p 'Password123!' \
  -d corp.local \
  -dc dc01.corp.local -dc-ip 10.0.0.10 \
  -op FULL --output-dir /tmp/full-run --zip -wk 100
~~~

## Detection footprint

| Signal | Default | Stealth |
|---|---|---|
| `5156` on `tcp/9389` (DC) | yes | yes |
| `5156` on `tcp/445` (DC + hosts) | yes | no |
| `1644`/`1138` NTDS Diagnostics (when tuned) | yes | yes |
| `4624` / `4634` on each member host | yes | no |
| `5145` SMB share access on member hosts | yes | no |
| `4648` explicit logon with alternate creds | yes | no |

A detection stack that only watches `tcp/445` will see nothing on a Stealth run. The reverse — only watching `tcp/9389` — detects both presets.

## References

- `src/soaphound/lib/collection_mode.py` — preset decision table in the shipped code
- [BloodHound Ingestion](BloodHound-Ingestion) — exact file list per preset
- [Detection](Detection) — defender-side rules per preset
