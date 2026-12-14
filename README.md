# Zero Trust for Standing Subscriptions

Research code accompanying **Zero Trust for Standing Subscriptions: Bounding
Post-Revocation Exposure in Publish/Subscribe Digital Twins** (reference manuscript:
`IEEE_TNSM-4.pdf`, IEEE Transactions on Network and Service Management).

This repository packages the existing local `zeroTrustDT` v2.1 artifact. It
implements request-time authorization, a provider-side notification gate,
subscription bindings, persistent revocation, retried and versioned gate updates,
and the evaluation against subscription deletion, leases, counter polling and
thin notifications. The broker does not require modification.

## Contents

| Path | Contents |
| --- | --- |
| `artifact/security/` | IdP, PEP/PDP, notification gate, usage control, persistent control plane |
| `artifact/benchmark/` | Workload generator and exposure, security, fault, performance, scalability and portability experiments |
| `artifact/deploy/` | Dockerfiles and digest-pinned Compose deployments for Orion-LD and Scorpio |
| `artifact/modelcheck/` | Bounded state-space explorer using the implementation's registry |
| `artifact/tests/` | Unit, regression and gate concurrency tests |
| `artifact/analysis/` | Figures, statistics, tables and LaTeX result macros |
| `artifact/legacy_v1/` | Earlier prototype needed for historical comparisons |
| `results/` | Existing derived results, state-space and stress reports, incident records and data manifest |
| `reference/results.tex` | Existing generated numerical macros for comparison |
| `SOURCE_MANIFEST.json` | Original source hashes, local source revision and reference PDF hash |
| `docs/` | Provenance, reproduction instructions and packaging validation |

For a short walkthrough, see [Getting started](docs/GETTING_STARTED.md).

## Start with the tests

Python 3.12 or later is required. The security plane, harness, tests and explorer
use only the Python standard library. Run from the repository root:

```bash
make test
```

This runs the existing test suite, including 12 randomized gate stress trials.
It does not start Docker. See [validation](docs/VALIDATION.md) for the actual
checks performed on this package.

## Re-run the deployment and experiments

Linux and Docker with Compose v2 are required. Before starting, adapt CPU
pinning in `artifact/deploy/docker-compose.yml` and the `ZTDT_HOST_CPUS` and
`ZTDT_FARM_CPUS` environment variables to the host. The original host had 32
logical CPUs; the defaults are specific to it.

```bash
make setup
cd artifact
./.venv/bin/python -c "from benchmark import harness; harness.up()"
./.venv/bin/python scripts/smoke.py A4-full
bash scripts/run_campaigns.sh quick
# Full campaigns; use a new output directory to avoid skipping existing runs:
ZTDT_RAW=../results/rerun bash scripts/run_campaigns.sh
# Stop the experiment deployment and remove its volumes:
./.venv/bin/python -c "from benchmark import harness; harness.down()"
```

The full campaign also invokes offline exploration; its original script pins
CPUs explicitly and must be adapted on smaller hosts. The original
[artifact README](artifact/README.md) documents ports, arms, parameters,
image digests, requirements and limitations. Its TDSC venue wording and local
Git tag references describe the earlier source package; this new folder has
no Git history. See [provenance](docs/PROVENANCE.md).

The prototype uses development credentials and no TLS. Its environment and
CPU settings are those of a research deployment. Generated `plane.env` keys,
runtime databases, environments and caches are excluded.

## Regenerate the published measurements

The separate file `zero-trust-standing-subscriptions-data.tar.gz` contains
existing raw campaigns and the earlier v2.0 data used by the stability analysis.
It is delivered beside this source folder. From this repository's root:

```bash
tar -xzf ../zero-trust-standing-subscriptions-data.tar.gz
python3 scripts/verify_data.py
make setup
make analysis
```

Outputs are written to `figures/`, `results/derived/`, `manuscript/generated/`
and `supplementary/generated/`. Generated LaTeX fragments are numerical tables
and macros; the reference PDF's manuscript `.tex` source is not part of this
code repository. New campaign data can be analyzed separately with `ZTDT_ROOT`;
see [reproduction](docs/REPRODUCIBILITY.md).

## Put the code on GitHub

Create an empty GitHub repository, then upload this folder's contents, or run
these commands **inside this folder** after replacing `YOUR_ACCOUNT` with your
account name:

```bash
git init -b main
git add .
git commit -m "Add standing-subscription Zero Trust research artifact"
git remote add origin https://github.com/YOUR_ACCOUNT/zero-trust-standing-subscriptions.git
git push -u origin main
```

Raw data are ignored by Git. The data archive can be distributed separately
through a release or research archive. No GitHub repository was created or
published while preparing this package.

## Attribution and license

The original MIT license and copyright notice for Gauthier Le Tat are preserved
in [LICENSE](LICENSE). Paper authorship and source-code copyright are separate;
this packaging does not invent or replace attribution. No DOI or publication
status is asserted beyond the supplied manuscript.
