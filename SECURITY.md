# Security policy

niobiumm is an identity provider, so security reports are important to us and we want to hear about them.

## Reporting a vulnerability

Please report vulnerabilities privately through GitHub's private vulnerability reporting: open the **Security** tab of this repository and choose **Report a vulnerability**. That is the only channel. Please do not open a public issue, pull request or discussion for a suspected vulnerability.

A useful report says what you found, which version or commit it affects, and how to reproduce it (a failing test, a request sequence or a short description of the steps). If you have a suggested fix, include it, but it is not required.

## Scope

In scope:

- the IdP binaries (`front`, `signer` and `admin`, built as the `niobiumm` binary);
- the container image built from the `Dockerfile` in this repository;
- the interface contract in `contract/` (a flaw in the contract itself, such as a gap that lets a conforming control plane end up unsafe).

Out of scope: vulnerabilities in third-party dependencies that do not affect niobiumm (report those upstream), problems that need a compromised host or root access on the box, and findings about the deliberately accepted limits listed in `docs/threat-model.md` and `docs/decisions.md`.

## Supported versions

Only the latest release is supported. Fixes are made on the main branch and released from there.

## Findings from the nightly fuzz run

The nightly fuzz run keeps the fuzzer's output off the public job log. When it finds a failing input, the input and the run's output leave the runner only as an archive encrypted to the maintainers' [age](https://age-encryption.org/) public key (the repository variable `NBM_FUZZ_RECIPIENT`), and the maintainers handle it like a private report. Without that variable set, the findings are discarded with the runner and the run only shows as failed. A maintainer opens the archive with `age -d -i <identity> fuzz-findings.tar.age | tar -x`.

## What to expect

We will read every report and reply through the private advisory thread. We will tell you whether we consider it a vulnerability, keep you informed as we work on a fix, and credit you in the advisory if you want that. This is a small project run by a small group, so we make no promise about response times, but we will not ignore a report.

Please give us a reasonable chance to fix the issue before you disclose it publicly. We will agree a disclosure date with you in the advisory thread.

`SECURITY_REGRESSIONS.md` lists the security properties the test suite guards and the tests that cover each one.
