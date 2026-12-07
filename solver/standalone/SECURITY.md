# Security policy

This repository builds a Bitcoin locking script and the transactions that spend it. A flaw that lets a spend be
forged below the stated level, makes the solver return a witness Bitcoin Core rejects, leaks key material, or lets
input crash or stall the solver is a security issue.

## Reporting

Report privately, in either of two ways:

- email **security@boli.technology**, or
- use GitHub's private vulnerability reporting: the **Security** tab of this repository, then
  **Report a vulnerability**.

Do not open a public issue or pull request for a suspected vulnerability.

Please include the affected version or commit, the level, a minimal input that shows the problem (a key seed and a
spend request are ideal) and what you expected instead.

You will get an acknowledgement within three working days. We aim to confirm or reject a report within ten
working days, and to agree a disclosure date with you before anything is made public. Reporters are credited
in the release notes unless they ask not to be.

## Scope

Everything in this repository: the script, key generation, the CPU and GPU search, the witness builder, the
vectors and the scripts.

## Supported versions

The latest release. Fixes are not backported while the version is below 1.0.

## Status

Test mode on regtest. Not yet independently audited.
