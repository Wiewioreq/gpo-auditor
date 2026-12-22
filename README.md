# GPO Auditor

Modular Active Directory Group Policy auditing, security analysis, change tracking and reports.

## Running locally

```sh
python -m gpo_auditor.main --help
```

Configure LDAP/TLS using the example configuration; prefer read-only credentials and keep generated reports private.

## Security

Configure placeholders locally; never commit secrets, generated reports or customer files. This source snapshot has undergone static review; integration and production tests have not been run.
