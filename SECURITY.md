# Security policy

This repository holds a verifier that others rely on to check signed evidence. A flaw that makes the verifier
accept something it should reject, or lets input crash or stall it, is a security issue.

## Reporting

Report privately, in either of two ways:

- email **security@boli.technology**, or
- use GitHub's private vulnerability reporting: the **Security** tab of this repository, then
  **Report a vulnerability**.

Do not open a public issue or pull request for a suspected vulnerability.

Please include the affected version or commit, a minimal input that shows the problem (a vector in the format
of `vectors/` is ideal) and what you expected instead.

You will get an acknowledgement within three working days. We aim to confirm or reject a report within ten
working days, and to agree a disclosure date with you before anything is made public. Reporters are credited
in the release notes unless they ask not to be.

## Scope

In scope: everything in this repository.

Out of scope: services and products built on this kernel. Report those to their operators.

## Supported versions

The latest release. Fixes are not backported while the version is below 1.0.

## Status

The code has not had an independent audit. Treat it accordingly.
