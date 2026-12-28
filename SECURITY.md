# Security policy

## Reporting a vulnerability

Please **do not** open a public issue. Report privately through GitHub: **Security → Report a vulnerability** on this repository (private vulnerability reporting).

Include what you found, how to reproduce it, and the impact you expect. We aim to acknowledge reports within 5 working days and to agree on a fix and disclosure date with you.

## Scope

In scope: the reusable workflows, scripts and scanner settings in this repository, for example:

- a way for a pull request to hide a finding or to pass the scan without an exception;
- a way for a pull request to run code with more than read access, or to read a secret;
- vulnerability details or secret values that reach a public log.

Out of scope: findings in the third-party scanners (report those upstream) and issues that need an already-compromised machine.

## Supported versions

Only the latest released version receives fixes.
