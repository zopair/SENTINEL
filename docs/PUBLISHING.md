# Publication channels

Where SENTINEL is published, where it is not, and what each channel requires. Checked on
28 December 2026 against each platform's own documentation; the source for every line is linked.

This page exists so that a reader can tell the difference between "the project is on a registry"
and "the project is production software". It is not. See [LIMITATIONS_AND_ROADMAP.md](LIMITATIONS_AND_ROADMAP.md)
and [WHAT_EVIDENCE_CAN_PROVE.md](WHAT_EVIDENCE_CAN_PROVE.md) for the scope of the claims.

## Published

| Artifact | Where | Built from | How it was verified |
|---|---|---|---|
| Container image | `ghcr.io/zopair/sentinel:1.0.0-rc.1` and `ghcr.io/zopair/sentinel:sha-ce0606a` | commit `ce0606a`, branch `release/publish-channels-2026-12-28` | [workflow run](https://github.com/zopair/SENTINEL/actions/runs/52381473368); manifest pulled anonymously; image config read back (`Entrypoint: sentinel`, `User: sentinel`, `org.opencontainers.image.version: 1.0.0-rc.1`) |

The image is built by [`.github/workflows/container.yml`](../.github/workflows/container.yml) from the
commit that triggers the run, and pushed with the run's own `GITHUB_TOKEN`; no repository secret and no
paid plan is involved. The index carries a linux/amd64 image and the build provenance attestation
that buildx attaches to it, so a puller can verify which workflow, commit and base image produced it.

Run it:

```bash
docker run --rm ghcr.io/zopair/sentinel:1.0.0-rc.1 --help
docker run --rm ghcr.io/zopair/sentinel:1.0.0-rc.1 run --seed 7 --steps 5
```

What the image contains: the `sentinel` command, the containment verifier and the independent
verifier, installed from this repository with no runtime dependencies beyond the Python standard
library, running as an unprivileged user.

What the image is not: a sandbox. The containment experiments need a Linux host that provides
bubblewrap or rootless Podman, and the image provides neither. Running the image does not contain
an agent, and it must not be presented as a security boundary.

Two subcommands behave as they do from a source checkout, not better: `sentinel web` needs
`lab.html` from the repository root and exits with an explicit error without it, and
`sentinel agent-containment` needs the host sandbox tools named above.

### Licence metadata, channel by channel

The licence in force is proprietary, all rights reserved (see [LICENSE](../LICENSE)). Each channel
carries it as far as that channel allows:

| Channel | Where the licence is stated | What it is |
|---|---|---|
| GitHub repository | `LICENSE` at the root, plus the README status line and the licence badge | Proprietary — all rights reserved; GitHub reads the root file for its licence label |
| Python package metadata | `pyproject.toml` (`license = "LicenseRef-Proprietary"`, `license-files = ["LICENSE"]`) and the `LICENSE` copied into the image | A custom SPDX reference: the terms are in the file, not in an SPDX identifier |
| Citation metadata | `CITATION.cff` (`license: LicenseRef-Proprietary`) | The same reference |
| Container image | `org.opencontainers.image.licenses="LicenseRef-Proprietary"` in `Dockerfile` and in `mcp_server/Dockerfile` | The label a registry shows for the image |
| MCP registry entry (`server.json`) | Not stated in the entry itself | The registry's server schema (2025-12-11) has no licence field: `ServerDetail` allows name, description, version, packages, remotes, repository, website and icons, and nothing else. The entry points at the OCI package, and that package's own label carries the licence. Adding an unsupported field would fail registry validation, so none is added |
| Plugin manifests (`plugin.json`, `.github/plugin/marketplace.json`) | `license: LicenseRef-Proprietary` | The same reference, so a marketplace that reads the manifest does not see the old MIT value |

## Not published

| Channel | Open to an individual, free, without a company or a card | What this project would need | Verdict |
|---|---|---|---|
| [PyPI](https://packaging.python.org/en/latest/tutorials/packaging-projects/) | Yes: registration is an email address and a password; publishing needs an API token | A PyPI account with a verified email address, and an API token for the upload | Not published. The package builds cleanly (`python -m build` produces an sdist and a wheel from `pyproject.toml`; the name `sentinel-deception-lab` is unregistered on PyPI), but no account exists for this project yet |
| [npm](https://docs.npmjs.com/creating-and-publishing-unscoped-public-packages) | Yes: free, and publishing needs 2FA or a granular access token with 2FA bypass | A JavaScript package | Not applicable: this is a Python project and publishing a placeholder package would misrepresent it |
| [Docker Hub](https://docs.docker.com/accounts/create-account/) | Yes: a Docker ID needs an email address and a six-digit verification code; the free plan includes unlimited public repositories ([plans](https://www.docker.com/pricing/)) | A second copy of the same image under a second registry account | Not published: the image is on GitHub Container Registry, and mirroring it adds an account without adding a reader |
| [GitHub Container Registry](https://docs.github.com/en/packages/working-with-a-github-packages-registry/working-with-the-container-registry) | Yes: free for public packages, authenticated by the repository's own token | Nothing further | **Published** |
| [Hugging Face Hub](https://huggingface.co/docs/hub/repositories-getting-started) | Yes: model and dataset repositories are free; static Spaces are free for everyone, while Gradio and Docker Spaces need a paid plan ([Spaces](https://huggingface.co/docs/hub/spaces-overview)) | A dataset or Space that adds something a reader cannot get from this repository | Not published: the honest artifact would duplicate this repository, and a Docker Space would need a paid plan |
| [AWS Marketplace](https://docs.aws.amazon.com/marketplace/latest/userguide/seller-eligibility.html) | Partly: individuals are a supported seller type, and free products need only an AWS account, the seller terms and a valid email; tax and bank details are required only for paid products | An AWS account (which requires a payment method to open), an ECR image and a listing under review | Not published: opening the AWS account needs a card, and a paid product would owe the 20% container listing fee ([fees](https://docs.aws.amazon.com/marketplace/latest/userguide/listing-fees.html)) |
| [Microsoft Marketplace](https://learn.microsoft.com/en-us/partner-center/account-settings/create-account) | No: enrollment requires business and publisher information and verification that the business is legally registered ([verification](https://learn.microsoft.com/en-us/partner-center/enroll/understand-the-verification-process)) | A registered business | Closed to this project as it stands |
| [Google Cloud Marketplace](https://cloud.google.com/marketplace/docs/partners/get-started) | No: the organisation must be in the Google Cloud Partner Network, incorporated in a supported region, and hold a vendor account and payment profile; products must be production-ready | A company and a production-grade product | Closed to this project as it stands |
| [NVIDIA NGC](https://docs.nvidia.com/ngc/ngc-private-registry-user-guide) | Only a private registry: an NGC account can push containers to its own organisation's registry | A public catalogue listing, which is NVIDIA-published software | Closed as a public channel; the private registry is not a publication |

## Version and tags

`1.0.0-rc.1` is a release candidate. The image tag `1.0.0-rc.1` names it, and the `sha-<commit>` tag
names the exact tree. No git tag and no GitHub release exists for it, and the image tag is not one.
