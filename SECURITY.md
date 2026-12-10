# Security Policy

## Status

Download Guard is a **development prototype**, not a production security product.
The binaries in this repository are unsigned, the file analyzer runs in-process, and
cloud rule updates are not implemented. Do not use this project as the only defense
on a production machine.

## Reporting a vulnerability

Please **do not open a public issue** for a vulnerability that could put users at
risk. Use GitHub's private vulnerability reporting:

1. Open the repository's **Security** tab.
2. Choose **Report a vulnerability**.
3. Include affected files/versions, reproduction steps, impact, and any suggested fix.

If private reporting is unavailable, open a minimal issue asking the maintainers for
a private contact channel, without publishing exploit details.

## Security-relevant design boundaries

- Only the native risk card's **拦截并删除** action may delete a download.
- Deletion verifies the recorded FileId and refuses directories/reparse points.
- The browser extension requests only `downloads`, `nativeMessaging`, `storage`, and
  `alarms`; it does not inject content scripts or read cookies/history.
- The native host uses a fixed extension ID allow-list and a per-user random token.
- The prototype uses a token-protected loopback transport with a named-pipe
  compatibility path. Review this before production deployment.

## Supported versions

This is pre-1.0 prototype code. Security fixes are applied to the latest `main` only.
