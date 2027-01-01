# Security Policy

This document describes how to report a security vulnerability in sbomify and what happens after you do. It covers the hosted platform at [app.sbomify.com](https://app.sbomify.com), self-hosted deployments of this repository, and the open source projects in the [sbomify GitHub org](https://github.com/sbomify).

**Our canonical security contact record is [`security.txt`](https://trust.sbomify.com/.well-known/security.txt), published on the [sbomify trust center](https://trust.sbomify.com) per [RFC 9116](https://www.rfc-editor.org/rfc/rfc9116).** Where this document and `security.txt` ever disagree about how to reach us, `security.txt` is authoritative.

- [Reporting a Vulnerability](#reporting-a-vulnerability)
- [What Happens Next](#what-happens-next)
- [Disclosure Policy](#disclosure-policy)
- [Supported Versions](#supported-versions)
- [Secrets and Credentials](#secrets-and-credentials)
- [Dependency Findings](#dependency-findings)
- [Static Analysis Findings](#static-analysis-findings)
- [API Access Tokens](#api-access-tokens)

## Reporting a Vulnerability

The sbomify team takes all security vulnerabilities seriously. Thank you for improving the security of our software. We appreciate your effort and your responsible disclosure, and we will make every effort to acknowledge your contribution.

**Report security vulnerabilities by emailing the sbomify security team at [security@sbomify.com](mailto:security@sbomify.com).**

That address is the one published in the `Contact` field of [`security.txt`](https://trust.sbomify.com/.well-known/security.txt). **To encrypt your report, use the OpenPGP key its `Encryption` field points to.** We deliberately do not repeat the key URL here, so that there is one place to change it. If that record lists no key, email us and we will arrange one before you send anything sensitive.

Please tell us what you found, how to reproduce it, what you believe the impact is, and include any proof of concept you have. Timestamps in UTC help us line your report up against our own logs.

Please report vulnerabilities in third-party modules to the person or team maintaining the module.

## What Happens Next

sbomify is a small team. This is what you can expect from us:

- **TO CONFIRM:** We send a first reply to every report within 14 days.
- We acknowledge every report, and we tell you the outcome, including when we conclude that what you found is not a vulnerability.
- We triage on whether an issue is being exploited and whether it is reachable from the Internet, rather than on score alone. That judgement sets the remediation deadline under our internal vulnerability management policy, which we share with customers and assessors on request.
- An actively exploited vulnerability is handled as a security incident rather than as a routine ticket, with the escalation that implies.
- We will keep you informed of progress towards a fix and an advisory, and we may come back to you for more information or guidance.

Reporting in good faith is never held against the person reporting, including where the finding turns out to be nothing.

## Disclosure Policy

When we receive a security report, one person takes ownership of it and coordinates the fix and the release:

- Confirm the problem and determine which versions and deployments are affected.
- Audit the surrounding code for similar problems.
- Prepare the fix. For [app.sbomify.com](https://app.sbomify.com) a fix reaches you when we deploy it; for self-hosted deployments it ships in a new container image and, where relevant, a new chart release.
- Publish an advisory on the [sbomify trust center](https://trust.sbomify.com/advisories/) once a fix is available. We publish through sbomify's own security advisory feature rather than GitHub's, and our public API serves each published advisory as a CSAF 2.0 document as well as JSON.

Please give us a reasonable opportunity to fix an issue before disclosing it publicly. We will credit you in the advisory unless you would rather we did not.

sbomify does not currently run a paid bug bounty programme.

## Supported Versions

**TO CONFIRM:** Only the latest [release](https://github.com/sbomify/sbomify/releases) is supported.

- The latest release gets bug fixes and security fixes. A fix comes in a new release. We do not patch older releases.
- Support for a release starts when we publish it and ends when we publish the next one. From that day the older release gets no more security updates.
- To stay supported, update to the latest release. The [self-hosting guide](https://sbomify.com/self-hosting/) describes how. The release notes start with the steps you must take, if there are any.
- On [app.sbomify.com](https://app.sbomify.com) we do the update for you.

For bugs and questions, open an [issue](https://github.com/sbomify/sbomify/issues).

## Secrets and Credentials

This section is about the secrets that the project itself uses. For tokens that you create in sbomify, see [API Access Tokens](#api-access-tokens).

- **Storing:** Secrets never go into the repository. CI scans every pull request for them. Secrets for CI are stored as GitHub Actions secrets. **TO CONFIRM:** All other secrets are stored in a password manager or in the secret store of the hosting platform.
- **Short-lived tokens:** CI signs build attestations and pushes to the GitHub container registry with tokens that are valid for one job only.
- **Access:** **TO CONFIRM:** Only the people listed in [GOVERNANCE.md](GOVERNANCE.md#who-has-access) have access.
- **Rotating:** **TO CONFIRM:** We replace every stored secret at least once a year. We also replace it when someone with access to it leaves.
- **After a suspected leak:** **TO CONFIRM:** We revoke the secret at once, replace it, and check what it was used for. We handle this as a security incident.

## Dependency Findings

Dependabot proposes updates for the Python, JavaScript, Docker and GitHub Actions dependencies of the application every day. For each release, CI uploads SBOMs of the Python packages, the JavaScript packages and the container image to sbomify.

**TO CONFIRM:** sbomify scans these SBOMs for known vulnerabilities. Our findings come from these scans and from Dependabot alerts.

We look first at findings that are exploited or reachable from the Internet, and then at the severity.

**TO CONFIRM:** These are the longest times, counted from the day when an alert or a scan first reports the finding. Our internal policy can only make them shorter.

| Severity | Time |
| --- | --- |
| Critical or high | 30 days |
| Medium | 60 days |
| Low | No fixed time. We take the fix with the regular updates. |

Within this time we do one of two things:

- We update, replace or remove the dependency.
- We write down an assessment: whether sbomify is affected, and why. Assessments are part of the VEX document that each release offers on the [trust center](https://trust.sbomify.com). If sbomify is affected and there is no fixed version yet, we update as soon as there is one.

**Licences:** **TO CONFIRM:** A Python or JavaScript package that ships with sbomify must not be available only under the GPL, the AGPL or a licence that forbids commercial use. The reviewer checks this when a package is added. If we find such a package later, we replace it before the next release. Tools that we use only for development and tests are not part of this rule.

**Before a release:** **TO CONFIRM:** The release manager checks the open findings before tagging. Each critical or high finding must be fixed or have a written assessment. An open licence finding stops the release.

## Static Analysis Findings

Three tools check every pull request to `master`:

- **CodeQL** checks Python, TypeScript and the GitHub Actions workflows. A rule on `master` blocks the merge when CodeQL reports a new security finding of high or critical severity.
- **Bandit** checks the Python code. The code quality job fails when it reports a finding. GitHub does not block the merge for this. **TO CONFIRM:** A maintainer does not merge while this job fails.
- **OpenGrep** reports to the security tab on GitHub for `master` and for branches of this repository. It does not block a merge, because many of its findings are only hints.

**TO CONFIRM:** These are the longest times. The days count from the day when the alert opens on GitHub.

| Finding | Time |
| --- | --- |
| CodeQL high or critical in a change, and Bandit | Before the merge |
| CodeQL high or critical in code that is already on `master` | 30 days |
| CodeQL medium, and OpenGrep findings of level error | 60 days |
| All others | No fixed time. We look at them when we change the code. |

A finding is closed when the code is fixed, or when a maintainer records that it is a false positive or cannot be exploited.

**TO CONFIRM:** From now on, every dismissal gets a written reason. It goes into the dismissed alert on GitHub. For Bandit it goes into a comment in the code that names the rule.

## API Access Tokens

For using and rotating API access tokens safely (scoping, expiry, rotation, and the legacy unscoped-token migration), see [docs/access-tokens.md](docs/access-tokens.md).
