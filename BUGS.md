# Known Bugs

## GLIBC version mismatch inside container
- **Summary**: The `status` binary inside the container requires `GLIBC_2.39`, but the deployed base image ships an older glibc, causing startup failure.
- **Error**: `/usr/local/bin/status: /lib/x86_64-linux-gnu/libc.so.6: version 'GLIBC_2.39' not found (required by /usr/local/bin/status)`
- **Impact**: Status agent fails to start in the deployed container; health endpoints and status panel remain unavailable.
- **Environment**: Remote server container image (likely Debian/Ubuntu with glibc < 2.39). Local build environment used a newer glibc when compiling.
- **Repro Steps**:
  1) Build the image with the current toolchain.
  2) Run the container on a host/base image with glibc < 2.39.
  3) Execute `/usr/local/bin/status` → startup fails with the glibc error above.
- **Suspected Cause**: Binary compiled against glibc 2.39 on host/build image; deployed runtime provides an older glibc. No compatibility shim present.
- **Suggested Fixes/Workarounds**:
  - Rebuild `status` using the same base image as runtime (e.g., align Dockerfile build stage to target glibc version) so it links against the older glibc available in container.
  - Alternatively, build a statically linked binary using musl (`musl-gcc`/`cargo build --target x86_64-unknown-linux-musl`) to remove glibc dependency.
  - Ensure CI uses the production base image for builds, or pin toolchain to match deployed distro glibc.

## `backup` restore commands arrive without `run_id` — the agent's required-`run_id` check is temporarily relaxed for `restore`

- **Summary**: The contract types `BackupCommand.run_id` as required
  (`config/shared-fixtures/api-contracts/backups-storage.json`,
  `agentCommands.BackupCommand`), but Stacker queues restore commands without
  it: `restore_command_params` (stacker `src/services/backup.rs:113-118`,
  branch `feature/backup-agent-queue`) builds `{"action":"restore","plan":…}`
  only. Per FEATURES.md §1 the agent must reject such commands — which would
  break restore end-to-end today.

- **Temporary relaxation (2026-11-30)**: `run_id` is now required for `dump`
  only (`src/commands/backup.rs` — `RawBackupCommand` /
  `BackupCommand::validate`). A `restore` without `run_id` executes and its
  report omits `run_id`; the agent warn-logs per command:
  `backup command carries no run_id: its report cannot be correlated to a backup_run (Stacker gap tracked in BUGS.md)`.

- **Impact**: until the Stacker side is fixed, a restore's report cannot be
  correlated to a `backup_run` (the report handler reads
  `command.parameters.run_id`, stacker `src/routes/agent/report.rs:313-347`),
  so a restored run can never be marked `"restored"` — the BDD expectation
  "the run is marked 'restored'"
  (`config/shared-fixtures/features/backups.feature`) does not hold for the
  restore leg. Dumps are unaffected.

- **Fix (Stacker side first, then revert the relaxation here)**:
  1. Include the restored run's id in `restore_command_params` /
     `enqueue_restore` (stacker `src/services/backup.rs:113-159`):
     `{"action":"restore","run_id":<backup_run.id>,"plan":…}`. The route
     already knows the run (stacker `src/routes/backup/mod.rs:392`).
  2. In this repo make `run_id` required for both actions again
     (`src/commands/backup.rs` `TryFrom<RawBackupCommand>` + `validate()`),
     drop the warning branch in `handle_backup`, and turn
     `tests/backup_command.rs::restore_without_run_id_is_accepted_and_reported_without_it`
     and `src/commands/backup.rs::restore_without_run_id_is_accepted_for_now`
     back into rejection tests.

- **Environment**: agent `src/commands/backup.rs` (WS-1 `backup` command,
  trydirect/status#150) against Stacker branch `feature/backup-agent-queue`.
