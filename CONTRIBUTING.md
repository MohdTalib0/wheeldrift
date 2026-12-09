# Contributing

## Development

```bash
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
```

All three must pass. CI runs the same commands.

## Changing a rule

wheeldrift is measured against held-out sets of benign PyPI releases. See [docs/evaluation.md](docs/evaluation.md). A rule change must:

1. come with a test in `tests/drift.rs` (a synthetic wheel showing the finding fires, or no longer fires);
2. bump `RULESET_VERSION` in `src/diff.rs` if any severity or rule ID changes;
3. say which benign set it was tuned on. A rate measured on the set a fix came from is reported as optimistic, never as the headline figure.

## Reproducing the measurements

```bash
cargo build --release
python3 scripts/fetch_pairs.py samples500 --top 500 --releases 4            # downloads wheels from PyPI
python3 scripts/fetch_pairs.py samples_heldout --top 500 --offset 500       # held-out set
python3 scripts/run_pairs.py samples500 target/release/wheeldrift           # add --provenance to compare publishers
```

The downloaded wheels are not committed. The package list, versions and file hashes are written to `manifest.json`, so a run can be repeated exactly.

## Malware samples

Do not commit malware samples, and do not open pull requests containing them. To report a detection gap for a real incident, describe it in an issue or a private report and include a synthetic fixture.
