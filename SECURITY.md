# Security Policy

## Reporting a vulnerability

If you discover a security vulnerability in deepdive, please report it responsibly:

- **Email**: ryukisha788@gmail.com
- Or open a private security advisory on GitHub: https://github.com/IloveSinigang666/DEEPDIVE/security/advisories/new

Please do not open a public issue for security vulnerabilities. Include steps to reproduce, affected version/commit, and any relevant proof-of-concept details.

We aim to acknowledge reports within 72 hours and provide a fix within 30 days.

## Scope

- Vulnerabilities in the deepdive tool itself (e.g., parser exploits, path traversal in archive extraction, sandbox escapes).
- False negatives that allow malicious code to pass undetected (treated as high priority).

## Out of scope

- Malware samples themselves (deepdive is a defensive scanner, not a malware repository).
- Vulnerabilities in scanned third-party code.

## Responsible use

deepdive is intended for defensive security research and authorized assessment of code, binaries, and repositories that you own or have explicit permission to test. Do not use this project to target systems without authorization. The repository contains no malware samples, exploit payloads, or credential-theft tools; test fixtures use only synthetic placeholder values.
