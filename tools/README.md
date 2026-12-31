# tOSERK scanner prototype

This directory contains the first executable piece of the tOS recovery design:
a **read-only installation integrity assessor**.

## Current scope

- Recognizes a tOS candidate through `etc/tos-release` with `ID=tos`,
  `ID=techos`, or `ID=techoperatingsystem`.
- Verifies a detached SHA-256 manifest signature with OpenSSL and an
  independently supplied trusted public key.
- Checks each file listed in the signed manifest.
- Produces one of three outcomes:
  - `healthy`: all listed checks pass.
  - `degraded`: only entries explicitly marked non-critical fail.
  - `critical`: the trust manifest/signature is invalid or a critical check fails.
- Emits human-readable or JSON output and exits with status 0/1/3 (2 means no
  candidate was found).

## Candidate installation format

The candidate root must contain:

- `etc/tos-release`
- `usr/lib/tos/integrity.manifest.json`
- `usr/lib/tos/integrity.manifest.sig`
- Every file named by the manifest

Manifest format:

```json
{
  "format": 1,
  "files": [
    {
      "path": "usr/lib/tos/core.bin",
      "sha256": "64 lowercase hexadecimal characters",
      "critical": true
    }
  ]
}
```

The signature is produced over the exact manifest bytes:

```sh
openssl dgst -sha256 -sign release-private.pem \
  -out integrity.manifest.sig integrity.manifest.json
```

The private signing key must never be shipped in tOSERK or the installed OS.
The corresponding public key must be embedded in the trusted tOSERK image
through its image build process. This repository does not yet contain a
production release key or a signed production manifest.

## Usage

Only pass roots that have already been mounted read-only by the trusted
recovery environment:

```sh
python3 tools/toserkscan.py --root /mnt/tos --public-key /usr/share/toserkscan/trust/tos-release.pub.pem
python3 tools/toserkscan.py --root /mnt/tos --json
```

The scanner never mounts devices, writes to candidate installations, repairs,
formats, or deletes anything. It does not yet discover or mount partitions
automatically, assess SMART health, or launch a desktop.

## Important limitations

This is a prototype, not a production trust system. Its result covers only the
files present in the signed manifest. Production use requires a release-key
provisioning and rotation design, a trusted image build, a complete critical
file inventory, filesystem and boot-chain checks, storage health assessment,
and external verification of the tOSERK image before boot. A passing scan does
not prove the absence of unknown malware.
