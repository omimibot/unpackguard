# Security Policy

## Supported Versions

Security fixes are provided on the latest minor release on `main`.

## Reporting a Vulnerability

If you discover a security vulnerability in `unpackguard` (such as an archive audit bypass, extraction containment escape, or resource-exhaustion denial of service):

1. Please **do not** open a public issue with an active exploit.
2. Report it via GitHub Private Vulnerability Reporting on `https://github.com/omimibot/unpackguard/security/advisories/new` or email `mikumaster@zxymiku.top` with a minimal reproducer archive or generator script.
3. We aim to acknowledge reports within 72 hours and coordinate a fix and disclosure.

## Scope & Threat Model

`unpackguard` is designed to safely audit untrusted archives in memory and extract validated regular files/directories into a fresh destination beneath a caller-controlled parent directory. Issues involving concurrent hostile modification of the destination's parent directory or malicious Python code inside ordinary `.py` files (outside startup hooks and `RECORD` integrity) are outside `unpackguard`'s threat model.
