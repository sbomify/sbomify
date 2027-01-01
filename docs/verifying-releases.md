# Verify a release

Check that a release comes from this project before you deploy it. The examples
use `v26.12.1`. Replace it with the release you want to check.

## Container image

The image of each release has a signed build provenance attestation. GitHub
Actions signs it with a [Sigstore](https://docs.sigstore.dev/) key that exists
only for that build. There is no public key to download: the signature names the
workflow and the tag that built the image, and the commands below check both.

With the GitHub CLI, after `gh auth login`:

```bash
gh attestation verify oci://ghcr.io/sbomify/sbomify:v26.12.1 \
  --repo sbomify/sbomify \
  --signer-workflow sbomify/sbomify/.github/workflows/ci-cd.yml \
  --source-ref refs/tags/v26.12.1
```

With [cosign](https://docs.sigstore.dev/cosign/system_config/installation/)
v2.6.6 or later:

```bash
cosign verify-attestation \
  --type https://slsa.dev/provenance/v1 \
  --certificate-identity "https://github.com/sbomify/sbomify/.github/workflows/ci-cd.yml@refs/tags/v26.12.1" \
  --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
  ghcr.io/sbomify/sbomify:v26.12.1
```

The same commands work for the copy on Docker Hub,
`docker.io/sbomifyhub/sbomify`. To deploy exactly the image you checked, use its
digest, see [Manual Deployment](deployment.md#manual-deployment).

## Source code

Release tags are signed with an SSH key since `v26.11.0`. The signer so far is
the GitHub account [vpetersson](https://github.com/vpetersson), which also
publishes the releases. GitHub serves the public signing keys of that account.

You need Git 2.34 or later, OpenSSH, `curl` and `jq`. In a clone of this
repository, save the keys to an allowed signers file and check the tag:

```bash
git fetch --tags
curl -fsSL https://api.github.com/users/vpetersson/ssh_signing_keys \
  | jq -r '.[] | "vpetersson \(.key)"' > /tmp/sbomify_allowed_signers
git -c gpg.ssh.allowedSignersFile=/tmp/sbomify_allowed_signers verify-tag v26.12.1
```

A good tag prints `Good "git" signature for vpetersson` and the command exits
with status 0. Do not use the source if it prints `No principal matched` or an
error. Tags before `v26.11.0` are not signed, so they always give an error.
