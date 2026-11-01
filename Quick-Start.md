# Quick Start

This page walks a first collection against a lab domain and opening the result in BloodHound CE.

## Credentials you need

Any domain user is enough for the Stealth preset. Default collection authenticates the same account to SMB on each targeted host, so a user with SYSVOL read is sufficient to collect GPO settings. Local admin on member computers is only required to collect user sessions.

Lab reference used across this wiki:

| Field | Value |
|---|---|
| Domain | `corp.local` |
| DC FQDN | `dc01.corp.local` |
| DC IP | `10.0.0.10` |
| User | `alice` |
| Password | `Password123!` |

## First collection (Stealth preset)

Stealth stays on `tcp/9389` only. Nothing hits SMB, so the first run is both low-noise and fast.

~~~bash
soaphound \
  -c Stealth \
  -u alice -p 'Password123!' \
  -d corp.local \
  -dc dc01.corp.local -dc-ip 10.0.0.10 \
  -op FIRSTRUN \
  --output-dir /tmp/soaphound-out \
  --zip
~~~

Expected end-of-run output (abbreviated):

~~~
[*] Collection preset: Stealth (ADWS-strict, TCP:9389 only)
[*] Authenticated to dc01.corp.local as alice@corp.local
[*] Pulled 1 domain, 7 OUs, 42 containers, 61 groups, 55 users, 12 computers, 3 GPOs, 2 trusts
[*] Cache.json written to /tmp/soaphound-out/Cache.json
[*] Writing BloodHound JSONs with prefix 'FIRSTRUN20261101163002_'
[*] Archive /tmp/soaphound-out/FIRSTRUN20261101163002_bloodhound.zip
[*] Total elapsed time: 00:00:11
~~~

Expected files in `/tmp/soaphound-out/`:

~~~
Cache.json
FIRSTRUN20261101163002_domains.json
FIRSTRUN20261101163002_containers.json
FIRSTRUN20261101163002_gpos.json
FIRSTRUN20261101163002_ous.json
FIRSTRUN20261101163002_groups.json
FIRSTRUN20261101163002_users.json
FIRSTRUN20261101163002_computers.json
FIRSTRUN20261101163002_bloodhound.zip
~~~

## Open in BloodHound CE

1. Launch the BloodHound CE Docker Compose stack (`docker compose up -d` from the official `bloodhound` repo).
2. Open http://localhost:8080 and sign in.
3. From the UI, choose **Administration → File Ingest** and upload the `*_bloodhound.zip` written above.
4. Once ingestion finishes, use the search box to validate: query the domain object (`corp.local`) and confirm the user, computer and group counts match the run log.

## Where to go next

- [BloodHound Ingestion](BloodHound-Ingestion) — pipeline details and object schema
- [Collection Presets](Collection-Presets) — Default vs Stealth trade-offs
- [AD CS Enumeration — `--cert-find`](AD-CS-Enumeration) — enumerate templates and ESC chains
- [Detection & Hunting Tips](Detection) — DC-side signals every preset leaves behind
