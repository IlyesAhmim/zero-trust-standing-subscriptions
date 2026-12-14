# Getting started

The `zero-trust-standing-subscriptions` folder contains the existing research
code associated with the supplied paper, organized for GitHub. The ZIP archive
with the same name contains the complete source folder.

1. Open a terminal in the repository root and run `make test` to execute the
   67 existing tests. Python 3.12 or later is sufficient for these tests.
2. Follow the [README](../README.md) to install the analysis dependencies and
   start the Docker experiments. Adapt the deployment CPU assignments to your
   machine before starting the stack.
3. To analyze the existing measurements, extract the separate
   `zero-trust-standing-subscriptions-data.tar.gz` archive into the repository
   root, then run `make verify-data`, `make setup` and `make analysis`.
4. Create an empty GitHub repository and upload this folder's contents. The
   README provides the Git commands. Raw data are excluded from Git and can
   be distributed separately through a release.

The repository includes Python programs, policies, Docker Compose deployment
files, experiments, tests, bounded state-space exploration and analysis tools.
The original MIT license is preserved. The complete LaTeX source of the supplied
PDF was not found in the source package and is not included.

See [validation](VALIDATION.md) for the checks performed on this package. The
full Docker campaigns were not rerun during preparation. No remote repository,
Git commit or push was created during packaging.
