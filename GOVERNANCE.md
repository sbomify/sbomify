# Governance

This page says how the sbomify project makes decisions, who has which role, and how people get access.

## Decisions

- We discuss changes in public, in issues and pull requests.
- Every change to `master` goes through a pull request. GitHub enforces this. It also requires signed commits and resolved review threads.
- Large design decisions are written down as [Architecture Decision Records](docs/ADR). A decision is accepted when its pull request is merged.
- When people disagree, they discuss it in the issue or pull request. **TO CONFIRM:** If they find no agreement, the project lead has the final say and writes the reason there.

## Roles

| Role | Tasks | Holder |
| --- | --- | --- |
| Project lead | Sets the direction and the [roadmap](ROADMAP.md). Settles disputes. Gives and removes access. | **TO CONFIRM:** Viktor Petersson ([vpetersson](https://github.com/vpetersson)) |
| Maintainer | Reviews and merges pull requests. Answers issues. Keeps the tests and the dependencies healthy. | **TO CONFIRM:** Viktor Petersson and Rana Aurangzaib ([aurangzaib048](https://github.com/aurangzaib048)) |
| Release manager | Checks that `master` is ready, including the [dependency findings](SECURITY.md#dependency-findings). Tags the release and writes the release notes. | Viktor Petersson |
| Security contact | Reads the mail to `security@sbomify.com`. Gives each report one owner. Publishes the advisory. See the [security policy](SECURITY.md). | **TO CONFIRM:** Viktor Petersson |
| Code of conduct contact | Handles reports under the [code of conduct](code_of_conduct.md). | **TO CONFIRM:** Viktor Petersson |

Everyone else who opens an issue or a pull request is a contributor. Contributors need no special access. They work from a fork, as [CONTRIBUTING.md](CONTRIBUTING.md) describes.

## Who Has Access

| Resource | People and accounts |
| --- | --- |
| Admin access to the GitHub organisation and this repository | Viktor Petersson. **TO CONFIRM:** name of a second person |
| Write access to this repository (merge pull requests, publish releases) | Viktor Petersson, his automation account [vpetersson-bot](https://github.com/vpetersson-bot), Rana Aurangzaib. **TO CONFIRM:** anyone else |
| Docker Hub account | **TO CONFIRM:** Viktor Petersson and a second person |
| Hosting of app.sbomify.com, and the sbomify.com domain | **TO CONFIRM:** Viktor Petersson and a second person |
| Mailbox of `security@sbomify.com` | **TO CONFIRM:** Viktor Petersson and a second person |

## How Someone Gets Access

Nobody gets write or admin access by default. The project lead decides, and reviews the person first. **TO CONFIRM:** These are the checks for every new person:

1. The person has merged work in this project, or works for the company behind it.
2. The project lead knows who the person is, either directly or through their employer.
3. The person uses two-factor sign-in and signs their commits.
4. The person gets only the access that the task needs.

A pull request adds the person to the table above. It is the record of the review. Access is given after it is merged.

Access is removed when the person leaves or when the role ends. **TO CONFIRM:** It is also removed after 12 months without activity. The table is updated at the same time.

## Continuity

The project must go on when one person is not available.

- More than one person can manage issues, merge pull requests and publish a release.
- CI builds and publishes the container images from the release tag. Nobody needs a personal registry login for it.
- Every resource in the table above needs a second person with access.
- **TO CONFIRM:** If the project lead is not available, Rana Aurangzaib takes over the role within one week.
- **TO CONFIRM:** A second person may act for sbomify, ltd, the licensor of the software.

## Changes to This Page

Changes go through a pull request that the project lead approves.
