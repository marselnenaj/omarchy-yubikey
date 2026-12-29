# Changelog

## Unreleased

## 0.6.9 — 2026-12-29

- Fix `yubikey.lock` stranded-lock recovery ordering (`Service.qml`, exported as `0.3.6`): trigger stranded-lock recovery in `applyPasswordPamState()` only after the complete password PAM readiness state (`configured`, `everLoaded`, `missingConfirmed`) has been updated, removing the premature `onPasswordPamConfiguredChanged` handler that could return early on first valid load or recovery reload.
- Update locked Rust dependencies (`Cargo.lock`), upgrading `zbus` from `6.6.0` to `6.10.0` to resolve `RUSTSEC-2026-0724` along with compatible crate maintenance updates.

## 0.6.8 — 2026-12-18

- Make the `yubikey.lock` PAM reload state machine strictly monotonic (`LockHelpers.js`, `Service.qml`, exported as `0.3.5`): once `/etc/pam.d/omarchy-lock-password` is confirmed missing, empty, invalid, or persistently unreadable, subsequent read errors (including `PermissionDenied` or repeated `ENOENT`) preserve the confirmed unavailable state and can never mark password PAM configured again until a fresh valid reload succeeds.
- Require an explicit control+module `auth` rule or `@include` directive in `hasValidPasswordPamAuth()`, abort active `passwordPam` on failure, and prove all PAM state-machine invariants across all 16 boolean states in `tests/lock-auth.test.cjs`.

## 0.6.7 — 2026-12-18

- Distinguish first-load PAM read errors from transient errors after a known-good load in `yubikey.lock` (`LockHelpers.js`, `Service.qml`, exported as `0.3.4`): a first-load read failure or empty/comment-only PAM file keeps password PAM unverified and refuses to acquire the first session lock instead of risking lockout without an explicitly verified recovery path.
- Bound PAM reload retries and verify `/etc/pam.d/omarchy-lock-password` contains an active `auth`/`@include` directive before accepting it.

## 0.6.6 — 2026-12-17

- Harden PAM ancestor-directory trust checks and umask handling in `scripts/configure-pam.py`.
- Use `O_EXCL | O_NOFOLLOW` atomic temporary files in `keyring-unlock` `store::save()` and harden `systemd/keyring-unlock.service`.
- Harden `yubikey.lock` and `yubikey.polkit` plugins (exported as `0.3.3`) with safe username matching, fail-closed PAM file handling, and bounded lid checks.
- Add CI workflow job timeouts and enable GitHub branch protection & secret scanning.

## 0.6.5 — 2026-12-16

- Update `ui/BarWidget.qml` to extend `BarWidget` with explicit vertical and transparent bar support (`root.vertical`, `root.barSize`, `bar: root.bar`) and `PluginBarApi` summon fallback.
- Enforce `Text.PlainText` across `ui/ControlPanel.qml` and `plugins/yubikey.lock/LockView.qml`, and sync the displayed control-center version string.
- Respect `Style.duration()` for animations in `plugins/yubikey.polkit/PolkitAgent.qml`.
- Add `"license": "MIT"` to `plugins/yubikey.lock/manifest.json` and `plugins/yubikey.polkit/manifest.json` (exported as `0.3.2`) and document plugin removal directly in the root `README.md`.

## 0.6.4 — 2026-12-09

- Update Keyring helper (`0.2.3`) locked Rust dependencies: `zeroize` 1.9.2,
  `sha2` 0.11.3, and routine maintenance updates including `zbus` 6.6.0,
  `clap` 4.6.10, `anyhow` 1.0.105 and `rpassword` 7.5.5 (#37, #41, #44).

## 0.6.3 — 2026-12-09

- Replace `fido2-rs` and `libfido2-sys` in the Keyring helper (`0.2.2`) with a
  minimal direct FFI wrapper against system `libfido2`. This removes 27 Cargo
  dependencies—including `openssl`, `openssl-sys`, `openssl-macros`, `libz-sys`,
  `bindgen` and `clang-sys`—leaving only symmetric/hash cryptographic crates in
  `Cargo.lock` and dropping Clang and OpenSSL as direct build prerequisites.
- Update locked Rust dependencies to resolve RustSec advisories and yanked
  versions (`serde_json` 1.0.157 for RUSTSEC-2026-0649/-0650/-0659, `serde*`
  1.0.230 and `pin-project-lite` 0.2.19).
- Enforce HTTPS and TLS 1.3 (`--proto '=https' --tlsv1.3`) on pinned CI tool
  downloads, add unit tests for `libfido2` request setup and response checks,
  and document the NSA PP-26-4956 cryptographic inventory and hardware
  boundaries in `docs/security-model.md` and `SECURITY.md`.

## 0.6.2 — 2026-11-08

- Keep primary control-center buttons' accent fill opaque during hover, press
  and keyboard focus. The host's translucent state fills left inverse text
  unreadable on dark surfaces. Secondary buttons retain the host state binding.
- Extend the native UI tests with real pointer/keyboard events and rendered
  pixel/contrast checks in dark and light palettes, including disabled controls
  and switching a primary button back to secondary at runtime.
- Pause the UI fixture's repeating screenshot timer while tests run, preventing
  reentrant test execution during animation and event waits.

## 0.6.1 — 2026-11-08

- Recheck the selected SSH copy's stable identity and both saved file contents
  after the typed permanent-deletion confirmation and before `fido2-token -D`.
  Changed, missing or symlinked copies stop without hardware deletion or SSH
  configuration changes. Retain the later checks before local cleanup.
- Add a regression test that changes the private handle, public file or complete
  pair, removes the handle or replaces it with a symlink during confirmation.
  Every case proves that the hardware deletion command is never invoked.

## 0.6.0 — 2026-11-08

- Use one language resolver for lock/Polkit text, digits and layout. Prevent a
  native English catalog from overriding the locale fallback. Add native tests
  for automatic, regional, explicit and live per-account language selection.
- Pair HKDF 0.13 with SHA-2 0.11; migrate the synchronous helper to zbus 6 through
  its supported `block_on` entry point. Exercise Secret Service on a private
  synthetic D-Bus, including session closure on wrong-password errors. Move
  secrets out of reply maps instead of cloning their plaintext buffers.
- Update OpenSSL to 0.10.82. Preserve the patched native dependencies and cipher
  zeroization; verify legacy encrypted stores without a migration.
- Release standalone lock/Polkit 0.3.1 and helper 0.2.1. Export provenance points
  to the suite tag independently of the standalone component version.

- OpenPGP card: the import button reads **Update key** once the key is imported,
  since importing again refreshes the certificate and card links, and is
  highlighted when the key is not linked, expired, revoked or disabled.
- Remove resident SSH keys from each key's row with two separate buttons:
  **Remove copy** deletes only the file in `~/.ssh` and keeps the key on the
  security key; **Delete from security key**, in the urgent colour, deletes the
  key itself permanently, after a warning in the confirmation dialog and the
  terminal and a typed `DELETE <application>`, then removes the copy. Only the
  credential of that very copy is deleted, found by the key handle in the copy
  (for a copy with a passphrase, by downloading the resident keys first): a copy
  of a key replaced since, or made on another security key, deletes nothing.
  The Git-host change is reviewed before the key is deleted.

- Create resident SSH keys from the control center. **Create SSH key** opens a
  terminal wizard for the algorithm, application, user ID (a random one by
  default, so keys for the same application do not replace each other), PIN
  and touch requirements and comment, shows the `ssh-keygen` command before running it,
  installs the handle like an imported one, prints the public key and offers the
  Git-host configuration.
- Show each resident SSH key's user ID next to its application, to tell apart
  keys made for the same application. Long (binary, hexadecimal) user IDs are
  shortened; filenames and credential handles stay out of the window.

- Fix translations of the standalone lock and Polkit plugins on Omarchy 4.5,
  whose `qs.Commons` exports its own `Translations` type. Their unqualified
  `Translations` resolved to it instead of the bundled loader, as the setup
  window's did before 0.5.0, so they stayed in English, lost right-to-left layout
  and failed on `strings.number`. They now import the bundled loader by a
  qualified local import.

- Tests: the PAM setup and key-removal tests pin English, as the installer
  tests already do. They matched English messages that `tr()` translated into
  the developer's own Omarchy language, so four of them failed on any non-English
  desktop.
- Translate the setup window into Brazilian Portuguese. The window now loads
  `i18n/control/<language>.json` for any language that has a catalog, then the
  base language's, instead of only German; other languages still fall back to
  English.

## 0.5.2 — 2026-11-06

- Integrate the reviewed Dependabot batch in PRs #5–#15: pinned checkout 7.0.1,
  Rust build/FFI/procedural-macro dependencies and chacha20poly1305 0.11.
- Explicitly retain key/state zeroization for the crypto update and add a
  compile-time regression guard. Verify decryption of a synthetic v1 store
  produced with chacha20poly1305 0.10.1, including rejection of wrong keys,
  changed credentials and modified ciphertext.
- Group routine minor/patch version updates while keeping crypto/hardware-auth
  and major changes separate. Leave security updates outside routine groups.

## 0.5.1 — 2026-11-06

- Update the locked `libz-sys` dependency from 1.1.30 to 1.1.31 for
  RUSTSEC-2026-0418. Unix builds no longer print the inherited compiler
  environment during the dynamic-zlib probe. Normal native build settings remain
  available for installer, CI and manual Cargo builds.
- Replace yanked `async-executor 1.14.0` with 1.14.1, fixing the upstream
  use-after-free regression during executor shutdown.
- Add a real build-output regression check with synthetic environment canaries,
  weekly Dependabot updates for direct/transitive Cargo dependencies and GitHub
  Actions, and daily RustSec audits of the locked dependency graph.

## 0.5.0 — 2026-11-06

- Import the OpenPGP key stored on a connected card into the account's GnuPG
  keyring after matching all populated card fingerprints in an isolated staging
  keyring. Report actual card links per slot, local secrets, revocation and
  expiry; keep ownertrust separate. Removal refuses local secret material and
  rechecks after confirmation.
- Copy the resident SSH keys of the security key into `~/.ssh` (`ssh-keygen -K`
  in a private directory, never over an existing file). Require matching key
  pairs and remove by stable identity with a post-confirmation file check.
- Manage opted-in Git hosts in `~/.ssh/omarchy-yubikey/config` with a global
  Include, effective `ssh -G` previews, manual-edit detection and reviewed
  updates on import/removal/reimport. Connection reuse defaults to off and
  explicitly overrides inherited multiplexing settings.
- Show bounded, selectable public fingerprints and SSH applications, with
  OpenPGP name/email hidden until requested. Keep card serials, filenames and
  credential handles outside the window.
- Resolve the bundled setup translation loader explicitly on Omarchy 4.5.

## 0.4.0 — 2026-11-04

- Add the root `yubikey.setup` marketplace plugin: bar entry and native window
  for status, keys, desktop authentication, GNOME Keyring, LUKS and PAM recovery.
- Keep authentication responses in explicit terminal actions, validate fixed
  argument vectors and prevent concurrent launches with private operation state.
- Add per-account PAM key addition/removal with versioned backups, preserving
  other accounts and refusing removal of the last or an ambiguous registration.
- Add component-specific setup, read-only backup listing and preservation of
  existing Keyring enrollments on helper setup.
- Provide English/German setup UI, responsive layouts, keyboard confirmation
  defaulting to Cancel, synthetic previews and native Quickshell checks.
- Keep standalone lock/Polkit plugins at 0.3.0 and Rust helper at 0.2.0.

## 0.3.0 — 2026-11-04

- Add all 50 Omarchy languages to the Keyring helper, guided setup, enrollment
  tools, PAM fallback prompt and desktop plugins, with English fallback.
- Follow per-account language choices, support live shell language changes and
  right-to-left layouts, and keep commands and confirmation literals stable.
- Bundle plugin catalogs in standalone exports and embed helper/PAM translations
  for offline use; validate catalog completeness and placeholder integrity.
- Protect shared PAM policy changes when other accounts are enrolled.
- Refuse stale or legacy automatic rollback before writing, preserving later
  account enrollments and permission changes.
- Release shell plugins at 0.3.0 and the Keyring helper at 0.2.0; existing
  credentials and encrypted stores remain compatible.

## 0.2.1 — 2026-11-04

- Standardize Keyring helper help, prompts, notifications, errors and source
  comments in English.
- Update the README and Keyring guide, clarify comments and document contribution
  writing conventions.
- Release the Keyring helper as 0.1.1; existing enrollment stores remain
  compatible. Standalone shell plugins remain at 0.2.0.

## 0.2.0 — 2026-11-04

- Default new PAM setup to PIN plus touch and explicit password fallback.
- Add a locally built, fail-closed PAM confirmation gate before the existing
  password stack; preserve deliberately selected touch-only/automatic modes.
- Route lock PINs only to the selected key conversation, add method buttons and
  stop automatic method switching/PIN retries after failure.
- Show actual Polkit PIN/password prompts and an explicit fallback button.
- Qualify shell color singletons to avoid collisions with newer Qt color types.
- Add opt-in signed per-account enrollment export/import with private Git as
  user-managed transport, pinned trust, review, revision checks and rollback.
- Test actual Linux-PAM conversations and real OpenSSH signatures in isolation.
- Publish updated standalone plugins at 0.2.0; leave Keyring helper at 0.1.0.

## 0.1.1 — 2026-11-03

- Add separate opt-in LUKS2 enrollment with explicit device selection, PIN plus
  touch, private header backups, optional backup/recovery keys and slot preservation.
- Verify newly added tokens without creating a second mapping of a mounted disk.
- Document manual mkinitcpio/Limine boot integration, a preserved fallback image,
  snapshot/resume support, absent-key password fallback and rollback.
- Include an optional hook-conversion drop-in that retains hardware choices
  and rejects unknown hooks, with isolated regression tests.
- Extend privacy checks for disk identifiers and boot/runtime artifacts.
- Leave desktop plugins and the Rust helper unchanged at component version 0.1.0.

## 0.1.0 — 2026-11-03

- Extract PAM examples, the FIDO2-aware Polkit dialog and the parallel-flow lock
  plugin into an independent source repository.
- Include an optional Rust helper for GNOME Keyring.
- Use neutral plugin IDs and project-owned FIDO relying-party identifiers;
  prototype stores require fresh enrollment.
- Add a guided installer with feature selection, key enrollment, conservative
  PAM changes, backups, rollback and optional Keyring startup integration.
- Add setup, rollback, security, contribution and publication documentation.
- Add automated software checks and synthetic regression coverage.
- Publish standalone distribution repositories for the lock and Polkit plugins.
- Include source archives and SHA-256 checksums; no prebuilt executables.

The validation scope and remaining hardware checks are documented in the release notes.
