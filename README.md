# GPO Auditor

Python auditing and reporting tool for Microsoft Active Directory Group Policy Objects (GPOs).

## Features

- Group Policy inventory and security analysis
- HTML dashboard and formatted Excel reporting
- Change tracking between scans
- Logging, diagnostics and optional notifications

## Repository layout

The current `main` branch contains [gporeportv4.py](gporeportv4.py), the original single-file implementation. A modular refactor is being developed separately; it is not part of the current main implementation.

## Usage notes

The tool requires access to an authorised Active Directory environment and the dependencies imported by the script (including LDAP and reporting libraries). Review the source, configure a suitably scoped account and validate reports in a lab before operational use. Do not include live credentials or confidential directory exports in the repository.
