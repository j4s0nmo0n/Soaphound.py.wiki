# Hackfest 2026 — Reconnaissance AD depuis Linux

**Event:** [Hackfest](https://hackfest.ca/) 2026 — Quebec City, October 2026

## Abstract

Active Directory reconnaissance from Linux has traditionally relied on LDAP queries and SMB-based tools. This talk explores an alternative approach: leveraging the Active Directory Web Services (ADWS) endpoint on `tcp/9389` to enumerate AD objects, trust relationships, certificate services, and privilege rights — all from a Linux host, with no LDAP or DCOM dependency.

We cover the internals of the MS-ADCAP, MS-XCEP, and MS-WSTEP protocols as implemented in Soaphound.py, walk through real-world attack chains (ESC4, BadSuccessor), and discuss detection opportunities for defenders monitoring ADWS traffic.

## Slides

- **[Download PDF](https://github.com/j4s0nmo0n/Soaphound.py/releases/download/hackfest-2026/Hackfest.Talk.-.Quebec.-.October.-.2026.pdf)** (from the [hackfest-2026 release](https://github.com/j4s0nmo0n/Soaphound.py/releases/tag/hackfest-2026))

## Demos

The following wiki pages document the techniques demonstrated during the talk:

| Demo | Wiki page |
|---|---|
| BloodHound collection over ADWS | [BloodHound Ingestion](BloodHound-Ingestion) |
| AD CS enumeration and enrollment via SOAP | [AD CS Enumeration](AD-CS-Enumeration) · [AD CS Enrollment](AD-CS-Enrollment) |
| ESC4 exploitation without DCOM | [Playbook: ESC4 via Full SOAP](Playbook-ESC4) |
| BadSuccessor via WS-Transfer writes | [Playbook: BadSuccessor](Playbook-BadSuccessor) |
| Trust auditing | [Trust Audit](Trust-Audit) |
| Privilege rights auditing | [Privilege Rights Audit](Privilege-Rights-Audit) |

## References

- [Soaphound.py — Collecting Active Directory Objects over ADWS from Linux](https://j4s0nmo0n.github.io/belettetimoree.github.io/Soaphound.py%20-%20Collecting%20Active%20Directory%20Objects%20over%20ADWS%20from%20Linux.html) (blog post)
- [FalconForce — SoapHound](https://falconforce.nl/soaphound-tool-to-collect-active-directory-data-via-adws/)
- [X-Force Red — Stealthy Enumeration through ADWS](https://www.ibm.com/think/x-force/stealthy-enumeration-of-active-directory-environments-through-adws)
- [Microsoft — MS-ADDM Protocol Documentation](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-addm/59205cf6-aa8e-4f7e-be57-8b63640bf9a4)
