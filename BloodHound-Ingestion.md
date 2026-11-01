# BloodHound Ingestion

Soaphound.py produces BloodHound-compatible JSON by driving the DC's Active Directory Web Services endpoint on `tcp/9389`. The output is the same JSON schema BloodHound CE already ingests from SharpHound and BloodHound.py, so no plugin is needed on the UI side.

## Pipeline

1. **Cache preparation.** The first ADWS pull emits a cache of `objectSid`, `objectGUID` and `distinguishedName` triples across all seen partitions and writes `Cache.json`. Every later collector resolves cross-object references through this cache instead of re-querying the DC.
2. **ADWS enumeration passes.** One Enumeration session on the DC is shared by every BloodHound-equivalent collector (domains, OUs, containers, GPOs, users, computers, groups, trusts). Pagination is handled transparently; failed batches retry rather than silently truncate.
3. **SYSVOL enrichment (Default preset only).** For each GPO discovered in step 2, Soaphound opens an SMB session on the targeted hosts, parses `GptTmpl.inf` and `Groups.xml`, and populates LocalAdmins, RemoteDesktopUsers, DcomUsers, PSRemoteUsers, GPP cpassword and the tracked privilege rights.
4. **Session collection (Default preset only).** For each computer the user can reach, Soaphound opens an SMB session and queries the remote NetWkstaUserEnum/NetSessionEnum equivalents through impacket to populate `Session` edges.
5. **JSON emission (and optional zip).** Every collector writes a `<prefix><timestamp>_<type>.json` file. If `--zip` is set, all BloodHound JSONs (not `Cache.json`, not `privilege_rights.json`) are bundled into `<prefix><timestamp>_bloodhound.zip`.

## Collected object types

| Type | Default | Stealth | Notes |
|---|---|---|---|
| Domains | yes | yes | Includes `trusts` subobjects |
| Containers | yes | yes | Including Configuration NC containers |
| OUs | yes | yes | Full gPLink parsing |
| GPOs | yes | yes | Object only; settings require SYSVOL |
| Users | yes | yes | All UAC flags, SPNs, Kerberoastable flag |
| Computers | yes | yes | Including LAPS presence and dMSA attributes |
| Groups | yes | yes | Including the four well-known security principals |
| ACLs | yes | yes | Parsed from `nTSecurityDescriptor` returned over ADWS |
| Trusts | yes | yes | Forest-wide via referral follow |
| GPO settings (LocalAdmins, RDP, etc.) | yes | no | Needs SYSVOL (`tcp/445`) |
| GPP cpassword | yes | no | Needs SYSVOL |
| Privilege rights | yes | no | Needs SYSVOL — written as `privilege_rights.json` |
| Sessions | yes | no | Needs SMB on member computers |

## CLI flags

| Flag | Purpose |
|---|---|
| `-c {Default,Stealth,ADWSOnly}` | Collection preset. Default: ADWS + SMB SYSVOL. Stealth: ADWS strict `tcp/9389`. `ADWSOnly` is a deprecated alias of Stealth, slated for removal in v1.5. |
| `-u`, `-p` | NTLM username/password. |
| `--hashes LM:NT` | NTLM pass-the-hash. |
| `-k` | Kerberos; use the ticket pointed to by `KRB5CCNAME`. |
| `-aesKey HEX` | AES128/256 Kerberos key (helps when SMB collection in Default mode needs RC4-free auth). |
| `-d DOMAIN` | Target domain. Can be omitted with `-k` if the ccache has it. |
| `-dc HOST` | DC hostname/FQDN. |
| `-dc-ip HOST` | KDC IP/hostname. Defaults to `-dc` value. |
| `-op PREFIX` | Prefix prepended to every output filename. |
| `--output-dir DIR` | Output folder. Defaults to current directory. |
| `--zip` | Bundle the BloodHound JSONs into one archive. |
| `-wk N` | Thread count for parallel SMB session collection. Default `100`. |
| `-v` | Verbose logging. |
| `--ts` | Prepend an ISO timestamp to each log line. |

## Example — Default collection, zipped

~~~bash
soaphound \
  -c Default \
  -u alice -p 'Password123!' \
  -d corp.local \
  -dc dc01.corp.local -dc-ip 10.0.0.10 \
  -op CORP \
  --output-dir /tmp/soaphound-out \
  --zip -wk 50
~~~

Produces: `Cache.json`, the seven BloodHound JSONs, `*_privilege_rights.json`, optionally `*_gpp_passwords.json`, and `CORP<timestamp>_bloodhound.zip` ready to import into BloodHound CE.

## OpSec Notes

- Transport: `tcp/9389` to the DC for all ADWS traffic, `tcp/445` to the DC and to every targeted computer for SYSVOL + sessions (Default only).
- DC-side events: `5156` for every ADWS TCP connection (Windows Filtering Platform must be configured to audit it); `1138` / `1644` on NTDS Diagnostics when Expensive/Inefficient search thresholds are tuned low enough.
- No `4662` on object access unless per-object SACLs are set on the queried containers.
- SMB enrichment surfaces `4624`/`4634` on the targeted member hosts and `5145` on the SMB share.
- The run writes `Cache.json` on disk; wipe it after exfil to avoid leaving an inventory artefact.

## References

- BloodHound CE: https://github.com/SpecterOps/BloodHound
- BloodHound JSON schema docs: https://support.bloodhoundenterprise.io/hc/en-us/articles/17303875666331
- ADWS protocol (MS-ADDM): https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-addm/
- Original SOAPHound (FalconForce): https://github.com/FalconForceTeam/SOAPHound
