# tOSERK integrity manifest format 2

Format 2 adds a closed-world inventory to the signed manifest. The scanner verifies every listed file and enumerates every protected inventory root. Any unlisted file, symlink, special file, unreadable subtree, invalid path, or missing inventory root is a critical failure.

The manifest itself and detached signature must be stored outside the protected inventory roots to avoid self-reference. The trust public key must be provisioned by the independently trusted tOSERK image, not loaded from the candidate installation.

## Example

```json
{
  "format": 2,
  "inventory_roots": [
    "usr/bin",
    "usr/lib/tos/core"
  ],
  "mutable_paths": [
    "usr/lib/tos/core/runtime-state.json"
  ],
  "critical_paths": [
    "usr/bin/techconfig",
    "usr/lib/tos/core/boot-policy.conf"
  ],
  "files": [
    {
      "path": "usr/bin/techconfig",
      "sha256": "REPLACE_WITH_64_LOWERCASE_HEX_CHARACTERS",
      "critical": true
    },
    {
      "path": "usr/lib/tos/core/boot-policy.conf",
      "sha256": "REPLACE_WITH_64_LOWERCASE_HEX_CHARACTERS",
      "critical": true
    }
  ]
}
```

The example hashes are placeholders and must be replaced with actual SHA-256 digests before signing. The example is not a production manifest.

## Rules

- The entire JSON document is covered by the detached signature. Sign the exact bytes that will be distributed.
- `inventory_roots` is a non-empty list of canonical relative POSIX directory paths. Roots must exist and must not overlap.
- Every `files[].path` must be a canonical relative POSIX path located inside exactly one inventory root.
- Every protected regular file must appear in `files` or in `mutable_paths`.
- `critical_paths` is a non-empty list of required critical system files. Every path must be inside an inventory root, appear in `files`, and be marked `critical: true`. Missing entries or entries marked non-critical fail closed.
- `mutable_paths` contains exact file paths, not directory prefixes. Mutable files must exist as regular files and are inventoried for presence/type safety but are not hash-verified; use this only for narrowly scoped runtime state.
- Symlinks and non-regular files inside inventory roots are rejected, including symlinked directories.
- Missing inventory roots and directory enumeration errors are critical failures.
- Paths containing `..`, `.`, empty components, backslashes, absolute prefixes, or repeated separators are invalid.
- Format 1 remains parseable for transition, but the scanner reports it as **degraded** because it cannot detect unexpected files.
- A healthy result means only that the supplied format 2 manifest and its declared inventory passed. It is not a malware-free guarantee and must not alone authorize destructive repair or network unlock.

## Generating and signing

The repository includes `tools/toserkscan-manifest`, a Bash release helper. It requires Bash, OpenSSL, jq, GNU find/coreutils, and sha256sum. Example (replace the paths with the actual staged release tree and independently provisioned key pair):

```bash
chmod 600 /secure/offline/tos-release-private.pem
bash tools/toserkscan-manifest \
  --root /srv/build/tos-root \
  --private-key /secure/offline/tos-release-private.pem \
  --public-key /secure/provisioned/tos-release-public.pem \
  --output-manifest /srv/release/integrity.manifest.json \
  --inventory-root usr/bin \
  --inventory-root usr/lib/tos \
  --critical usr/bin/techconfig \
  --critical usr/lib/tos/techBoot
```

Add narrowly scoped `--mutable RELATIVE_FILE` arguments only for files that genuinely must change at runtime. The generator rejects symlinks, special files, overlapping inventory roots, missing critical files, mutable/critical overlap, key mismatch, unsafe output placement, and private keys with group/other permissions. It refuses to overwrite an existing manifest or signature. Review the generated manifest before release; the tool cannot decide whether the selected inventory roots cover every security-critical OS component.

The release pipeline must generate the manifest from a controlled build output, review the inventory and mutable-path allowlist, sign it using a release private key held outside the repository/build artifact, and distribute the detached signature. The corresponding public key must be embedded in the independently verified tOSERK image. Do not put private signing keys in this repository or in the installed target system. The generator is a release helper, not a substitute for reproducible builds, code review, key custody, key rotation/revocation, or boot-chain verification.
