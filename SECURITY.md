# Security policy

sup2amp is designed to handle sensitive material: database schemas today, and later connection strings, user emails and id mappings. Please treat reports about it accordingly.

## Reporting a vulnerability

Use GitHub's private vulnerability reporting for this repository (Security tab → "Report a vulnerability"). If that option is not available, open an issue that says you have a security report and ask for a private contact. **Do not put exploit details, credentials or personal data in a public issue.**

## What counts

- Anything that makes the tool send data off the machine, store credentials, or write personal data somewhere unexpected.
- A report that leaks statement text, row data or secrets.
- Unsafe handling of untrusted SQL dumps or file paths.
- Dependency issues that affect the published tool.

## Not covered

- Weaknesses in Supabase or AWS Amplify themselves. Report those to their vendors.
- Findings that only apply when you run a future write command against a database you did not mean to target; check the command's dry-run output first.

## Handling data while using the tool

- Run it on a machine you control.
- Keep mapping files and dumps out of version control (the default `.gitignore` already excludes `.sup2amp/`, `*.mapping.json`, `*.dump`, `*.backup` and `.env*`).
- Share reports rather than dumps when asking for help; reports contain object names and line numbers only.
