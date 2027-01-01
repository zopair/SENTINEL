# Third-party notices and licence audit

> **Document control:** version 1.0 · 2026-12-27 · [change log](OWNER_RIGHTS_CHANGELOG.md) · owner: ALY HUSSEIN ZOPAIR (علي حسين زبير)

This is the inventory of external components in the SENTINEL repository, with their licences
and any effect on the licensing strategy in [LICENSING.md](LICENSING.md). It is written for
review by a lawyer and by a procurement reviewer. It is not legal advice.

## Summary

| Category | Count | Licence position | Effect on the project's licence choice |
|---|---|---|---|
| Runtime Python dependencies | 0 | Not applicable | None. Nothing copyleft is distributed with the package |
| Development and test tools | 4 | MIT, MPL-2.0, Apache-2.0 | None: development tools are not distributed with the software |
| Vendored third-party source | 0 | Not applicable | None |
| CI actions | 6 distinct, across two workflows | MIT | None |
| Container base images | 2 files, one base image | Python-2.0 plus the Alpine userland | Distribution of a built image carries the base image's obligations; see section 4 |
| Published standards referenced | Several | Not software licences | None |

The practical conclusion: **there is no licence conflict with any of the three options in
[LICENSING.md](LICENSING.md)**, because the distributed artifact is this project's own code
with no third-party runtime dependency.

## 1. Runtime dependencies

`pyproject.toml` declares `dependencies = []`. The package installs nothing else. The two
verifiers implement their cryptography in this repository: Ed25519 from RFC 8032 in
`verifier_v2/ed25519.py`, and a canonical JSON encoding in `verifier_v2/canonical.py`. No
third-party cryptographic library is bundled or required.

## 2. Development and test tools

Declared in `pyproject.toml` under the `dev` extra. They are used to build and test the
project; they are not distributed with it.

| Component | Purpose | Licence | Notes |
|---|---|---|---|
| pytest | Test runner | MIT | Not distributed |
| hypothesis | Property-based testing | MPL-2.0 | File-level copyleft. Not distributed, and no source from it is copied into this repository |
| bandit | Static security analysis | Apache-2.0 | Not distributed |
| pip-audit | Dependency audit | Apache-2.0 | Not distributed |

Because none of these is vendored or shipped, MPL-2.0's file-level obligations are not
triggered by distributing this project.

## 3. Continuous integration components

Six distinct actions are used across the two workflows. All are MIT licensed. The three used
in `tests.yml` are pinned by commit SHA; the four in `pages.yml` are referenced by version tag.

| Workflow | Component | Licence | Notes |
|---|---|---|---|
| `tests.yml` | `actions/checkout` | MIT | Pinned by commit SHA |
| `tests.yml` | `actions/setup-python` | MIT | Pinned by commit SHA |
| `tests.yml` | `actions/upload-artifact` | MIT | Pinned by commit SHA |
| `pages.yml` | `actions/checkout` | MIT | Already counted above; used again here |
| `pages.yml` | `actions/configure-pages` | MIT | Build environment only |
| `pages.yml` | `actions/deploy-pages` | MIT | Build environment only |
| `pages.yml` | `actions/upload-pages-artifact` | MIT | Build environment only |

The GitHub Actions runner images and GitHub's own services are used under GitHub's terms;
they are the build environment and are not distributed with the software.

## 4. Container base image

Two container definitions use the same base image:

| File | Base image |
|---|---|
| `lab/containment/AgentProcess.Containerfile` | `python:3.12-alpine` |
| `lab/podman/AgentFixture.Containerfile` | `python:3.12-alpine` |

The base image brings:

* **CPython**, under the Python Software Foundation Licence (Python-2.0), which requires the
  licence text to travel with distributions of Python or of a work derived from it.
* **Alpine Linux and musl libc**, under their own licences (musl is MIT; the Alpine userland
  includes components under MIT, BSD and GPL-2.0, among others).
* The Python packages installed into the image by the container definitions.

Consequence for distribution: publishing a *built image* is distribution of the base image's
components, so the image's notices and, where required, the corresponding source offer must
accompany it. Publishing the *repository* does not have that effect. This matters for the
commercial track: a commercial licence that permits redistribution of a built image should
place the notice obligation on the distributor, which section 4.4 of
[COMMERCIAL_LICENSE_DRAFT.md](COMMERCIAL_LICENSE_DRAFT.md) begins to do. **Action item:** if
images are published from this project, add a notices layer to the image build that carries
the base image's licence files.

## 5. Standards and specifications referenced

RFC 8032 (Ed25519), RFC 9162 (Merkle tree logs) and the other standards named in the documents are published
specifications. The canonical JSON encoder in `verifier_v2/canonical.py` follows section 2 of
this project's own specification, not an external standard. This project implements them; it does not copy their text, and referencing a
standard creates no licence obligation. The test vectors used from RFC 8032 are published for
that purpose.

## 6. Data and evidence in the repository

The evidence bundles under `artifacts/` were produced by runs of this project's own code. They
contain no third-party data, no personal data and no real credentials; the synthetic
environment is inert by construction. The screenshots under `docs/history/screenshots/`
capture this project's own pages, not third-party sites.

## 7. Attribution in the repository

The copyright holder is named in [LICENSE](../../LICENSE), [CITATION.cff](../../CITATION.cff)
and [COPYRIGHT.md](COPYRIGHT.md). No third-party component is attributed to the holder, and no
third-party copyright header appears in this repository's source files, because none was
copied in.

## 8. How to keep this audit true

* When a dependency is added, add it to this file with its licence and say whether it is
  distributed.
* Keep the runtime dependency count at zero unless a change is deliberate; it is part of the
  project's argument that the evidence can be checked on a machine with nothing installed.
* Re-run the dependency audit in CI (`pip-audit` is part of the development tooling) and
  record any advisory that affects a development tool.
* If an image is published, add its notices at build time rather than relying on this file.
