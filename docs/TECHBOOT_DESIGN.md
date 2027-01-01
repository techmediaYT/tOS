# techBoot design baseline

**Status:** native running-system Qt prototype implemented; pre-OS EFI boot manager and full platform integration remain unimplemented.

## Platform assumptions

tOS is intended to be a Debian-based operating system with a near-cutting-edge Linux kernel, its own boot flow, Plymouth startup presentation, and the techInstaller installation experience. Those platform components are not currently defined or built in this repository, so this document records the intended integration contract rather than claiming that a bootable system exists.

## Boot menu concept

The supplied tBoard 2 sketch is the visual reference for the first techBoot menu:

- A tOS/techBoot identity in the upper-left of the main panel.
- A compact status area across the top for time/date and boot-session status.
- A large, clear list of detected boot entries, each paired with its own operating-system logo/brand mark as drawn in the sketch. The sketch shows:
  - tOS 12+ with the tOS logo and its detected device path (example shown as `/dev/sda`);
  - Windows Boot Manager with the Windows logo;
  - Fedora with the Fedora logo.
- A visible selected-entry state and a clear launch affordance.
- A lower action row for **Advanced startup**, **Startup check**, and **Power**.
- A dark, high-contrast presentation with a subtle grid/gradient treatment. The final visual should use tOS branding and remain readable at common laptop and tablet resolutions.

The entries above are examples from the sketch, not fixed menu entries. techBoot must enumerate actual firmware boot entries and supported OS installations at runtime; it must never assume that a device is `/dev/sda` or that Windows/Fedora are installed.

## Required behaviour

1. **UEFI-first boot flow.** Discover and launch valid UEFI boot entries. Do not make GRUB a required part of the tOS architecture.
2. **Safe discovery.** Read firmware boot variables and discover supported EFI loaders without modifying other operating systems' boot files or NVRAM entries during ordinary startup.
3. **Entry identity and branding.** Display each detected OS/loader with its matching logo or brand mark, friendly name, and actual device/partition identity where it can be verified. Resolve branding from verified OS/loader identity rather than hardcoding the example entries. If identity or logo assets cannot be verified, use a neutral fallback icon instead of showing the wrong OS logo. Do not infer identity from drive letters or unstable Linux device names alone.
4. **Startup check.** Run a bounded, read-only startup assessment before presenting any automatic repair choice. A failed integrity check must not silently launch destructive repair.
5. **Advanced startup.** Expose recovery and maintenance choices only when the corresponding environment is actually installed and independently bootable. Internal tRE and external tOSERK/ERK must be distinguished.
6. **Power.** Provide explicit shutdown/restart actions and do not silently power-cycle storage devices during boot selection.
7. **Fallback.** If the graphical menu cannot start, retain a simple firmware-compatible boot path and a diagnostic route rather than making the machine unbootable.
8. **Plymouth handoff.** The tOS Plymouth theme owns the startup animation; techBoot should hand off cleanly without flashing an unrelated splash or starting a second competing animation.
9. **Installer integration.** techInstaller must register tOS boot files and a verified UEFI entry, preserve existing boot entries by default, and provide a clear rollback path if registration fails.

## Component boundaries

- **UEFI firmware:** owns firmware boot variables and initial loader execution.
- **techBoot:** tOS boot selection, entry discovery, startup-check presentation, and handoff to the selected loader.
- **Plymouth:** startup/shutdown visual presentation after the selected tOS loader has taken control.
- **techInstaller:** installs the tOS base, kernel/initramfs, Plymouth assets, techBoot files, and recovery layout; validates the installed boot path before declaring success.
- **tOSERK / tRE:** recovery environments. They are separate boot targets, not merely menu themes.

## Prototype implemented

`tools/techboot/` now contains a native C++17 / Qt 6 Widgets running-system prototype. It reads firmware entries with `efibootmgr -v`, renders per-OS marks for tOS, Windows Boot Manager and Fedora (with a neutral unknown fallback), shows UEFI entry IDs and available device-path details, and can request a one-time `BootNext` selection followed by reboot. It includes read-only startup-check reporting, an Advanced startup dialog that filters registered recovery-like UEFI entries and exposes firmware setup, an explicit selected-entry boot action, and a Power menu limited to Restart and Shut down (plus Cancel). Firmware setup and recovery are deliberately not mixed into Power. A GitHub Actions workflow builds the prototype.

The prototype runs inside an already booted Linux session; it is not the pre-OS techBoot EFI application shown in the ultimate architecture. Recovery filtering currently relies on labels in registered UEFI entries; it does not yet independently discover external ERK media, verify EFI loader signatures, register internal tRE, or provide a firmware-level fallback. The selected-entry action is explicit and one-time, while ordinary entry discovery remains read-only. The logos are currently vector-drawn identity marks, not official vendor artwork packages.

## Not implemented yet

This repository still has no tOS root-filesystem definition, kernel/initramfs build, EFI application or pre-OS bootloader source, Plymouth theme package, techInstaller source, install-image builder, or hardware boot test harness. The prototype is useful for developing the menu experience and safe UEFI entry-selection flow, but it does not make the machine boot through techBoot before Linux starts. Full integration depends on the tOS base image, installer interfaces, signed loader assets and real firmware testing.
