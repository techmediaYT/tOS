# techOperatingSystem (tOS)

This repository contains the tOS project entry point and recovery tooling.

## Current implementation

- [tOSERK scanner](tools/toserkscan.py) — read-only signed-manifest assessment with healthy, degraded, and critical outcomes. It is a prototype, not yet a complete Live image.
- [techBrute CLI](tools/techbrute.py) — read-only storage inventory and conservative source/destination physical-device preflight. It does not yet perform imaging, file carving, repair, or recovery writes.

## Architecture

- [Recovery and Trust Architecture](docs/RECOVERY_ARCHITECTURE.md) — design baseline for tUH, the encrypted `/base` rebuild vault, tRE/tRDE, techBrute, tOSERK, network lockdown, and staged implementation.

**tOSERK is a recovery-focused configuration of tOS Live, not a separate OS distribution.** It reuses the tOS Live base and tDE desktop with recovery-specific packages, services, policies, and startup assessment.

## Tests

Run the standard-library test suite from the repository root:

```sh
python3 -m unittest discover -s tests -v
```

GitHub Actions runs the same test suite on pushes and pull requests.

## Implementation status

The scanner and storage preflight are early, limited tools. The remaining recovery components are not implemented merely because they are described in the architecture document. No production signing keys, bootable tRE/tOSERK image, encrypted `/base`, tUH service, or end-to-end recovery workflow is delivered yet.

For more information, visit https://t-os.onepage.me.
