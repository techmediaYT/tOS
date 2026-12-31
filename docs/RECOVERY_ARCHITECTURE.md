# tOS Recovery and Trust Architecture

**Status:** Architecture specification — proposed, not yet implemented.

This document records the intended recovery, rebuild, and compromise-containment architecture for tOS. It is a design baseline, not a claim that these protections are already present in released builds.

## 1. Design goals

- A damaged or compromised installation must not be allowed to certify itself as trustworthy.
- Recovery must remain possible when the normal kernel, desktop, compositor, display manager, updater, or local recovery environment is broken.
- User data must be protected before destructive repair is attempted.
- Local rebuilds must use authenticated, integrity-checked source material.
- TPM 2.0 must not be a mandatory requirement. Hardware-backed security may strengthen protection when available, but a software-only path must remain possible.
- Graphical maintenance and recovery environments use tDE and retain tDE's customization model.

## 2. Components and trust boundaries

### tOS

The installed operating system. It performs normal operation, health monitoring, update management, and first-line self-repair.

### techUpdateHelper (tUH)

The narrowly scoped update authority for the local rebuild vault. It is the only component authorized to update vault contents. Its authorization must be revocable independently of the running updater.

### `/base`

An encrypted local rebuild vault maintained transactionally by tUH.

- tUH: authorized to read and write through a narrow update interface.
- tRE: authorized to consume verified rebuild content read-only.
- Normal users, applications, `techconfig`, and ordinary root processes: no vault decryption or write authorization.
- Vault contents are authenticated and checked against signed manifests before use.
- A failed or interrupted update must leave the previous known-good vault generation usable.
- The vault is not an ordinary mountable directory and must not expose a general-purpose copy/export interface.

TPM 2.0 is optional. Software-only key protection is supported, with an explicit limitation: secrets reconstructed by software running under a compromised kernel cannot be guaranteed secret from an attacker controlling that kernel. Binary obfuscation alone is not a security boundary. The implementation must document its threat model and use independent verification, least privilege, short-lived authorization, and hardware-backed protection when available.

### tRE (techRecovery Environment)

A small, independently bootable recovery installation, targeted at approximately 5 GB. It has its own boot-critical components and does not depend on the installed tOS kernel, desktop, compositor, display manager, or normal system services.

tRE is entered automatically only when tOS's normal repair and rollback attempts fail and the installation is no longer considered reliable. It is not a normal boot-menu entry, application, or user-invokable command.

tRE provides diagnostics, logs, package and dependency repair, kernel/initramfs and boot repair, snapshot/update rollback, data recovery, and access to the verified read-only rebuild interface for `/base`.

### tRDE (techRecoveryDesktopEnvironment)

tRDE is the recovery edition of tDE, not a separate unrelated desktop. It should reuse as much of the existing tDE shell and UI as practical, with recovery-specific integrations and isolated services. It runs on its own recovery compositor, techRecoveryCompositor, and must not depend on the normal techCompositor session.

### techBrute

The data-recovery engine exposed through both CLI and a graphical interface. The CLI and GUI share one engine, safety policy, recovery map, and resumable session format.

Before risky repair, techBrute prioritizes preserving or imaging the source. It must never save recovered data to the same physical device being scanned. It should adapt read strategies, preserve progress maps, support resumption, and report partial or unreadable results honestly. It must not endlessly retry a physically failing device or claim it can recover overwritten, physically destroyed, or inaccessible encrypted data.

### tOSERK (tOS Emergency Recovery Kit)

A recovery-focused configuration/profile of **tOS Live**, normally distributed as an externally bootable Live USB image. It is not a separate operating-system distribution: it reuses the tOS Live base, kernel/userspace, packaging, and tDE desktop, adding recovery-focused packages, services, policies, and startup assessment. This avoids maintaining a second OS while keeping the kit independent of the installed target system. It is the final recovery authority when installed recovery infrastructure cannot be trusted.

tOSERK must not depend on the installed `/`, `/base`, or `/techRecovery` to boot or operate. Its boot chain and recovery payload must be authenticated independently. The Live image is built from the same tOS Live foundation; independence is from the target installation, not from a separately maintained OS. It periodically verifies its own signed boot components, recovery payloads, manifests, and filesystem integrity. A running kit cannot be the sole judge of its own trustworthiness; the image must also be verifiable before boot and, where possible, by another trusted environment.

tOSERK is useful even when tOS is healthy. It has both:
- **Manual Maintenance:** for a healthy installation or a user-requested maintenance task.
- **Emergency Recovery:** for critical damage, compromise, or loss of trust.

At startup, tOSERK scans available storage for tOS installations and assesses them:
- **Healthy:** all required checks pass; enter Manual Maintenance.
- **Degraded:** non-critical issues exist; explain them and offer targeted maintenance. Do not automatically escalate to Emergency Recovery.
- **Critical/untrusted:** essential integrity or boot/recovery guarantees fail; enter Emergency Recovery.

A scan cannot prove the absence of every unknown vulnerability or malware family. "Healthy" means all defined checks passed, not mathematical proof of perfection.

## 3. Recovery escalation

1. tOS detects a fault and attempts supported automatic self-repair or rollback.
2. If repair succeeds, reboot normally and report what changed.
3. If the system remains unreliable, automatically boot tRE.
4. If tUH compromise is detected, revoke its authorization and lock `/base`. Do not let the compromised updater unlock itself.
5. If tRE or its recovery compositor is compromised, do not trust it to certify or rebuild itself. Boot tOSERK from external media.
6. tOSERK independently verifies its own image and the target installation, then wipes and recreates the compromised `/techRecovery` partition from authenticated recovery components.
7. If the main installation is also untrusted, tOSERK can reinstall it from verified installation media and rebuild sources.
8. If tOSERK cannot establish a trusted source or verify the result, stop and request a known-good replacement kit or installation image. Never boot an unverified recovery environment merely to keep the process moving.

A "wipe" operation must be narrowly scoped and explicit. Rebuilding `/techRecovery` must not erase `/home` or `/base`. Reinstalling the main OS must preserve user data by default and clearly explain any operation that could destroy it. Cryptographic erasure is only meaningful when the relevant data is actually encrypted and all copies of its keys can be invalidated.

## 4. tOSERK operating modes

### Manual Maintenance

Available even when the installed tOS is healthy. Tasks may include diagnostics, storage checks, backup and restore, rebuilding `/base`, recreating `/techRecovery`, boot repair, and an explicitly requested clean installation.

### Emergency Recovery

Used when the installation is critically broken or untrusted. It prioritizes data preservation, identifies which trust components failed, reconstructs recovery infrastructure, and reinstalls tOS only when needed.

### Installation assessment

The assessment must distinguish:
- **Integrity:** signatures, manifests, hashes, boot-chain state, and trusted component versions.
- **Operational health:** filesystem errors, storage health, failed services, bootability, and hardware faults.
- **Trust status:** whether the authority that produced or last modified a component is still trusted.

A passing health check is not a substitute for cryptographic integrity verification.

## 5. Network isolation after compromise

When tOS determines that its installation is compromised, it enters network lockdown:

- Disable Wi-Fi and wired networking through the strongest supported host controls.
- Persist the lockdown across reboot.
- Refuse ordinary applications and services permission to re-enable networking.
- Do not provide a general-purpose browser or an in-OS recovery-media writer.
- Display instructions to obtain tOSERK using a separate trusted device, such as a laptop or phone, and to verify the downloaded image before flashing it.

The installed, compromised OS must not be trusted to manufacture its own trusted recovery USB. Hardware-level network controls vary by device; software lockdown cannot guarantee isolation against an attacker with firmware or physical control.

## 6. Desktop consistency and customization

Every graphical environment in this ecosystem uses tDE's design language and customization model:

- **tDE:** normal desktop.
- **tRDE:** recovery desktop edition.
- **tOSERK:** standalone maintenance and emergency-recovery desktop.

Users can customize the topbar, dock, wallpaper, theme, accent, panel layout, and supported effects in all three environments. The dock is on the **LEFT**, not centered. Recovery mode may automatically reduce or disable expensive effects if graphics hardware is unstable, but it must not remove customization controls.

tRDE and tOSERK must use self-contained desktop sessions and must not rely on the potentially damaged installed tOS session. tRDE's techRecoveryCompositor is isolated from normal techCompositor. techBlur remains enabled by default when graphics are stable and falls back safely when instability is detected.

## 7. Partition and storage principles

The intended layout retains standard Linux `/` and `/home` partitions and adds dedicated recovery and rebuild storage. Exact partition ordering and filesystem choices remain installer decisions.

- `/boot` and `/boot/efi`: standard boot partitions as appropriate for the machine.
- `/techRecovery`: independent recovery environment, approximately 5 GB target.
- `/`: normal tOS root filesystem.
- `/home`: user data.
- `/base`: encrypted local rebuild vault, updated transactionally by tUH.

The installer must check available capacity and clearly explain the partition plan. The recovery partition and vault must not be overwritten by ordinary package updates. Rebuild and recovery operations must verify physical-device identity before writing, especially when source and destination partitions share a disk.

## 8. Implementation order

This architecture is intentionally staged. Do not present later stages as implemented merely because their design is documented.

1. **Threat model and trust-state definitions:** define signed manifests, key lifecycle, revocation, compromise signals, and recovery authorization.
2. **Bootable tRE prototype:** independent kernel/initramfs, read-only diagnostics, recovery logs, and a minimal tRDE session.
3. **tOSERK Live image:** independently bootable image, signature verification, installation discovery, and healthy/degraded/critical assessment.
4. **Recovery partition lifecycle:** safe creation, verification, wipe, and rebuild of `/techRecovery`.
5. **`/base` vault:** encrypted storage, tUH transactional writer, tRE read-only consumer, rollback, and integrity verification.
6. **techBrute integration:** shared CLI/GUI engine, safe imaging, recovery maps, and destination checks.
7. **Network lockdown:** persistent isolation with clear user instructions to use a separate device for tOSERK media.
8. **Desktop parity:** tDE customization and left dock across tDE, tRDE, and tOSERK.

Each stage needs automated tests, failure-injection tests, and documented recovery procedures before it is considered production-ready.

## 9. Non-goals and safety boundaries

- No mandatory TPM 2.0 dependency.
- No claim that obfuscating a key inside an executable makes it impossible to extract.
- No self-certification by a potentially compromised tUH, tRE, or tOSERK process.
- No destructive write tests on a source drive being recovered.
- No automatic formatting or erasure of user data.
- No endless retry loop against failing hardware.
- No automatic boot of a recovery image whose authenticity or integrity cannot be established.
- No general-purpose browser in compromised-system lockdown.
