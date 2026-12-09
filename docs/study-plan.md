# Study plan: capability drift in consecutive PyPI releases

## Question
How often do normal PyPI releases gain new capabilities compared with the release before? How does that compare with malicious releases?

Capabilities measured:
- startup hooks
- native code
- opaque data
- new install locations
- (from v0.2) network, subprocess, credential access and decode-then-exec

## Novelty claim
This would be the first measurement of capability drift across consecutive **PyPI** releases. Startup hooks (`.pth`, `sitecustomize`, PEP 829 `.start`) get first-class treatment, and the tool ships as an open CI gate. RogueOne (ICSE 2024) diffed consecutive releases for npm. This study is the Python counterpart and measurement.

## Datasets
- **Normal releases:** the top 500 PyPI packages by downloads. Use each package's last N consecutive release pairs, wheels only (sdists are analysed separately).
- **Malicious groups, reported separately:**
  - **A, new malicious packages (2024 style):** these mostly run code at install time (setup.py). Source: Datadog malicious-software-packages-dataset, OpenSSF malicious-packages. Use `inspect`, since there is no baseline.
  - **B, hijacked legitimate packages (2026):** litellm 1.82.7/1.82.8 and 1.107.0, telnyx 4.87.1/4.87.2, mistralai 2.4.6. Compare against the last known-good release.
  - **C, evasive new packages (DevGating, Sept–Dec 2026):** mailreader, confext, colook, basic-crypt and the others.

## Metrics
- **Per rule and per group:** the share of release pairs flagged.
- **False-alarm rate:** the share of normal release pairs with any finding at or above `high`.
- **Catch rate:** the share of malicious releases with at least one finding at or above `high`.
- **Baselines** (from [RogueOne](https://doi.org/10.1145/3597503.3639199), npm, Tables 1–3):
  - Maloss-SDIFF flags 0.6–2.7% of normal updates and catches 12–14% of rogue ones.
  - RogueOne flags about 5% of normal updates and catches about 76% of rogue ones.

## Safety rules
- Malicious samples are handled only inside a disposable VM.
- They are analysed statically and never installed or imported.
- Publish package names and findings only. Never redistribute samples.

## Pitfalls to report honestly
- **Selection bias:** most of Datadog's dataset was found by GuardDog.
- **"Benign" means presumed benign:** popular packages are not verified clean.
- **Version gaps:** quarantined versions are gone from PyPI, so their last known-good baselines need care. Example: the last clean release before litellm 1.107.0 is unclear (1.106.2 or 1.106.4).
- **Out of scope for v0.1:** dynamic behaviour, and sdist build-time code.

## Milestones
- **By 23 Dec:** Experiment 1 (v0.1 file-level rules) and a data post.
- **By mid-January:** a short arXiv note.
- **By early March:** v0.2, Experiment 2 and the full paper.
