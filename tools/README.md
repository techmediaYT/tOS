# Recovery tooling prototypes

## tOSERK installation scanner

`toserkscan.py` is a read-only integrity assessor. It recognizes tOS roots,
verifies a detached SHA-256 manifest signature using a trusted public key
supplied by the booted recovery environment, and checks each listed file.

It reports:
- `healthy`: all checks represented by the signed manifest pass.
- `degraded`: only explicitly non-critical file checks fail.
- `critical`: the manifest, signature, format, or a critical file check fails.

It does not prove that the installation is free of unknown malware. It does
not discover or mount partitions, assess storage hardware, or launch tOSERK.

## techBrute storage preflight

`techbrute.py` is the public CLI entry point. It currently exposes only safe,
read-only storage inventory and source/destination separation checks:

```sh
python3 tools/techbrute.py list
python3 tools/techbrute.py list --json
python3 tools/techbrute.py check-destination /dev/sda2 /dev/sdb1
```

The preflight resolves each selected node to a supported physical disk and
fails closed if the physical parent cannot be established. It rejects source
and destination partitions on the same physical disk and checks stable
hardware identity when available. Inventory includes model, transport,
read-only/removable flags, filesystem identifiers, and mountpoints.

**No imaging, repair, formatting, file carving, or block-device writes are
implemented yet.** The current tool must not be described as a completed data
recovery engine. A future imaging engine must use a resumable recovery map,
keep the source read-only, verify destination capacity and physical-device
separation, and require explicit confirmation before any write.

## Tests

Run from the repository root:

```sh
python3 -m unittest discover -s tests -v
```
