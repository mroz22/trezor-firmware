# Firmware Dark

Firmware Dark is unofficial Trezor firmware for the Core models, built by [mroz22](https://github.com/mroz22) in
[mroz22/trezor-firmware](https://github.com/mroz22/trezor-firmware), a fork of
[trezor/trezor-firmware](https://github.com/trezor/trezor-firmware), for use with Suite Dark
([mroz22/trezor-suite-dark](https://github.com/mroz22/trezor-suite-dark)). It is not a SatoshiLabs product, and Trezor
devices show it as unofficial firmware.

This file is the project's memory. Read it before working here and keep it current when a decision or a fork commit
changes. Notes outside this file are not authoritative.

## How the fork is built

- `main` is upstream `main` plus a short, linear series of fork commits. It is rebuilt on every sync with upstream and
  then force-pushed. Upstream exists only as the `upstream` remote (`https://github.com/trezor/trezor-firmware.git`,
  fetching `main`, push disabled); the fork keeps no mirror branch.
- Other branches of the repository: `feat/coinjoin-payment`, the firmware side of Suite Dark's pay in coinjoin
  ([draft pull request 1](https://github.com/mroz22/trezor-firmware/pull/1) into `main`, not in the builds), and
  old upstream branches from 2019 to 2022, among them `master`, still the default branch. GitHub shows Run workflow
  only for workflows on the default branch, so releases need `main` as the default branch; changing it is a settings
  change for the owner.
- Order of the series: this documentation commit, then the commits carried from open upstream pull requests, then
  the other flavour commits. `git log --oneline --reverse upstream/main..main` lists it; refer to commits by subject,
  SHAs change on every sync.
- Commit kinds:
    - Flavour, meant only for the fork: subject `flavour: <summary>`, no type and no scope; the body says what and why.
    - Carried upstream pull request: the pull request's commits, cherry-picked unchanged, until upstream merges them;
      the sync that sees them upstream drops them. Refer to such pull requests without `#` (`trezor-firmware PR 8581`).
- Sync: back up `main` as `backup/main-pre-sync-<yyyymmdd>`, `git fetch upstream`, rebase the series onto
  `upstream/main`, drop carried commits upstream has merged, check that `secmon.bin` is still the released one (see
  Decisions) and the monotonic versions, let CI build it, then ask the owner before the lease-pinned force-push.

## Decisions

Taken by the owner on 2026-12-16 unless dated. Ask the owner before reversing any of them.

- The repository is `mroz22/trezor-firmware`, kept for its coinjoin payment work instead of a new
  `mroz22/trezor-firmware-dark` (2026-12-17).
- The security model of Trezor's shared `UNSAFE, DO NOT USE!` vendor header is accepted (see Security).
- Models: all Core models eventually (T2T1, T2B1, T3B1, T3T1, T3W1); Trezor Model One (T1B1) is excluded. The pilot
  is Safe 7 (T3W1) only.
- Content: as close to upstream as possible, plus the current commits of trezor-firmware PR 8582 (experimental
  Cardano pay-to-contact, with Nostr routed in production builds) and PR 8581 (experimental pay-to-contact on bitcoin
  testnets), which stacks on it (2026-12-18).
- Universal firmware only for now. Version numbers stay upstream's (`core/embed/projects/firmware/version.h`).
- Two build variants:
    - `retail`, for retail bootloaders: `PRODUCTION=0` without `BOOTLOADER_DEVEL`, so xtask embeds
      `vendorheader_unsafe_signed_prod.bin` and signs the image with the public dev keys
      (`core/embed/xbuild/src/trezor.rs`, `get_firmware_vendor`). On T3W1 the kernel embeds
      `core/embed/models/T3W1/secmon/secmon.bin`, which must be the secmon SatoshiLabs released
      (`core/embed/projects/kernel/build.rs`, `embed_secmon_binary`). Upstream `main` carries it since release 26.12
      (`chore(core): embed bootloader and secmon binaries`); before, only release tags did and Firmware Dark carried
      the file itself.
    - `devkit`, for devel bootloaders (such as the owner's not-for-sale Safe 7): `BOOTLOADER_DEVEL=1`, the
      `DEV ONLY, DO NOT USE!` header signed with dev keys and a secmon built from source. It runs only on devel
      bootloaders. Which variant a given unit accepts is found out on the unit.
- No `dev_keys` in hardware builds: `PRODUCTION=0` would otherwise accept translations and Ethereum/Solana definitions
  signed with keys whose private halves are in this repository (commit `flavour: accept only production-signed
  translations and definitions`). Debug builds (`pyopt=false`) still enable it through `debug`.
- `FIRMWARE_MONOTONIC_VERSION` and `SECMON_MONOTONIC_VERSION` (`core/embed/models/<MODEL>/versions.h`) never exceed
  upstream's released values. The bootloader raises the device counter to the value of every image it boots and then
  refuses lower ones (`core/embed/projects/bootloader/version_check.c`); a higher value would lock official firmware
  out, on T2T1 and T2B1 permanently (OTP). The embedded secmon must not be older than the one the device has run.

## Security

Read from upstream code at 79ebc86eeb (2026-12-16); untested on devices unless stated.

- Anyone can sign firmware for the unsafe header: its firmware keys are the public keys of the trivial private keys
  `0x47…`, `0x48…`, `0x49…` (2 of 3; `core/embed/models/<MODEL>/vendorheader/vendor_unsafe.json`,
  `python/src/trezorlib/_internal/firmware_headers.py`). Firmware Dark has no key of its own.
- The bootloader compares vendors by the vendor string only (`core/embed/sec/image/image.c`, `vendor_header_hash`;
  `core/embed/projects/bootloader/workflow/wf_firmware_update.c`, `detect_installation`). Official firmware to
  Firmware Dark or back erases the seed. Any unsafe-header image over Firmware Dark keeps it when its version is at
  least the installed `fix_version`, after one confirmation on the device, so a malicious firmware can replace
  Firmware Dark and keep the seed. Only the fingerprint on the install screen (behind its info or menu button) tells
  the images apart. On T2T1 (no secure element) such an image could also read the storage and brute-force the PIN
  offline (`storage/storage.c`); a passphrase protects the funds.
- Each boot shows the vendor screen: red on T2T1, T3T1 and T3W1, a click required, 1 s delay
  (`core/embed/projects/bootloader/fw_check.c`). Changing it needs a vendor header signed by SatoshiLabs.
- T2B1, T3B1, T3T1 and T3W1 have lockable bootloaders: a locked one refuses the unsafe header ("Install restricted").
  Unlocking (`trezorctl device unlock-bootloader`) erases the seed and the device's private secret keys for good, so
  the device authenticity check fails from then on, also with official firmware (`wf_unlock_bootloader.c`).
- T3W1 with the retail unsafe header: the bootloader starts a 1-hour watchdog, because the header lacks
  `VTRUST_ALLOW_UNLIMITED_RUN` (`core/embed/projects/bootloader/main.c`), so the device restarts after an hour.
- `PRODUCTION=0` also leaves out other hardening: the embedded bootloader upgrade, nRF authentication on T3W1, external
  tamper detection and reset-flag checks (`core/embed/projects/firmware/src/stm32/main.c`,
  `core/embed/projects/kernel/main.c`).

## CI and releases

- `.github/workflows/firmware-dark.yml` replaces all upstream workflows (commit `flavour: replace the upstream
  workflows with the Firmware Dark build`). Every push and pull request builds the matrix (now T3W1 `retail` and
  `devkit`, universal) on GitHub-hosted runners with Nix, checks the image with trezorlib (vendor header, signatures,
  the released secmon in `retail`) and uploads `firmware-dark-<MODEL>-<variant>-<x.y.z>-<rev8>.bin` with its
  fingerprint as an artifact. It uses no secrets.
- A release is a manual run (Actions, Run workflow) on `main` with `release` checked, possible once `main` is the
  default branch. It creates the GitHub release
  `firmware-dark-v<x.y.z>-<rev8>` at that commit with the binaries, `SHA256SUMS` and `FINGERPRINTS`. The fingerprint
  is what the device shows before installing; the SHA-256 covers the whole file.
- Suite Dark installs it from Settings, Device, Danger area, Install Firmware Dark: it downloads the release asset
  (through Tor when Tor is on) and checks it against a SHA-256 pinned in the Suite Dark build. Every Firmware Dark
  release therefore needs a Suite Dark commit with the new hashes. The Suite Dark side is described in its
  `SUITE_DARK.md`.

## Postponed

Do not start these without the owner.

- The other Core models (T2T1, T2B1, T3B1, T3T1) and Bitcoin-only builds.
- Coinjoin payments (`feat/coinjoin-payment`) in the builds.
- Reproducible builds with `build-docker.sh` and a fingerprint comparison before a release.
- Hosting the binaries on `dl.suite-dark.fyi` instead of GitHub releases.
- A vendor header of Firmware Dark's own, which only SatoshiLabs could sign.
