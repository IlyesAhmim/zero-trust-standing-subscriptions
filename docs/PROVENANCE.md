# Provenance

Prepared on 2026-12-11 from the existing local `TDSC_submission/artifact`
package, source Git revision `b18298836cd1d8911695803dbd04fa744cec20a1`.
The original project identifies `v2.1-campaign` as the measurement version and
`v2.1.1-portability` as a later portability correction. Those tags belong to
the source repository and are not recreated in this package.

The reference is the supplied `IEEE_TNSM-4.pdf`, titled *Zero Trust for Standing
Subscriptions: Bounding Post-Revocation Exposure in Publish/Subscribe Digital
Twins*. Its SHA-256 is recorded in `SOURCE_MANIFEST.json`. The local artifact
contains the same experiment families and baselines. Its existing generated
macros agree with the manuscript on 711 exposure runs, 703 valid runs, median
gate commit delay 3.5 ms, and median additional latency 0.40 ms at 100 updates/s.
These correspondences support using this local artifact; a PDF alone cannot
prove which exact Git revision was used to produce it.

All copied artifact files, including historical documentation, retain their
original bytes. `SOURCE_MANIFEST.json` records their hashes. New files provide
repository documentation, Make targets, Docker build-context exclusions and
data-integrity verification. There
are no algorithm, policy, protocol or benchmark changes.

The original `artifact/README.md` is preserved, including its older TDSC venue
wording, earlier author list references, historical Git tags and audit paths.
Those paths refer to the larger source submission, whose internal reviews,
submission letters and manuscript drafts are not included here. A verbatim
copy is also retained in `docs/ORIGINAL_ARTIFACT_README.md`.

Included results are existing measurements, not measurements newly generated
while packaging. The data archive contains `results/raw/` and
`results/superseded_v2.0/raw/`; the latter enables the stability analysis.
Pilots, unrelated digital-twin services, private deployment keys, virtual
environments and Git history are excluded. Existing incident and test logs are
historical and can mention paths on the original machine.

The reference manuscript PDF and its LaTeX source are not redistributed. The
existing MIT license notice is retained verbatim; no replacement copyright,
DOI, publication status, repository URL or additional author claim is invented.
