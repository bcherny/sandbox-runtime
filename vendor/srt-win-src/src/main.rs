//! `srt-win` — CLI for the sandbox-runtime Windows network fence.
//!
//! Subcommands:
//!   install | uninstall                — provision/remove the
//!                                         `srt-sandbox` user account +
//!                                         user-SID-keyed WFP filters
//!                                         (one UAC prompt)
//!   user   status | read-cred | trust-ca — inspect the sandbox user
//!   wfp    status | uninstall          — inspect/remove WFP filters
//!   exec   -- <target> [args...]       — spawn under the two-hop
//!                                         sandbox-user lockdown
//!
//! `status` subcommands write one line of JSON to stdout and exit 0.
//! Mutating subcommands require elevation and write human-readable
//! progress to stderr. `exec` propagates the child's exit code.

use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(name = "srt-win", version, about)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Provision the dedicated `srt-sandbox` user account + the
    /// user-SID-keyed WFP filter set in one elevated step.
    ///
    /// Self-elevates via UAC if not already running as admin (one
    /// prompt; the elevated child does the work and the parent
    /// relays its exit code). Idempotent — re-running rotates the
    /// sandbox user's password and refreshes the WFP filters.
    ///
    /// Exit codes:
    ///   0  — installed (or already installed with the same
    ///        port-range; no changes)
    ///   10 — UAC prompt cancelled by the user
    ///   12 — WFP filter install failed
    ///   13 — already installed under this sublayer with a
    ///        DIFFERENT port-range; pass `--force` to replace
    ///   14 — sandbox user provisioning failed
    ///   1  — other error (parse, elevation check, etc.)
    Install {
        /// Sublayer GUID (default: compile-time constant).
        #[arg(long)]
        sublayer_guid: Option<String>,
        /// Loopback port range (`LOW-HIGH`, default 60080-60089).
        #[arg(long, value_name = "LOW-HIGH")]
        proxy_port_range: Option<String>,
        /// Replace an existing install whose port-range differs
        /// (otherwise exits 13).
        #[arg(long)]
        force: bool,
    },
    /// Remove the srt-win WFP filters under the sublayer and the
    /// `srt-sandbox` account, its credential file, and the setup
    /// marker (unless `--keep-user`). Self-elevates via UAC if not
    /// already admin. Best-effort also removes the legacy
    /// `sandbox-runtime-net` discriminator group if a prior install
    /// left it behind.
    Uninstall {
        #[arg(long)]
        sublayer_guid: Option<String>,
        /// Keep the `srt-sandbox` account, its credential file,
        /// and the setup marker. Without this flag they are all
        /// removed (the credential is useless without the
        /// account and vice versa, so they're treated as one
        /// unit).
        #[arg(long)]
        keep_user: bool,
    },
    /// Inspect the sandbox user account that `srt-win install`
    /// provisions (and that the sandboxed child runs as).
    User {
        #[command(subcommand)]
        sub: UserCmd,
    },
    /// Inspect/remove the persistent WFP filters.
    Wfp {
        #[command(subcommand)]
        sub: WfpCmd,
    },
    /// Add/remove explicit ACEs for the sandbox user on file paths
    /// so the sandboxed child can (`grant`) or cannot (`stamp`)
    /// read/write them. State is persisted in
    /// `%LOCALAPPDATA%\sandbox-runtime\state.db` so concurrent
    /// brokers refcount and a crash mid-session is recoverable by
    /// the next `acl` op.
    Acl {
        #[command(subcommand)]
        sub: AclCmd,
    },
    /// Spawn a process inside the sandbox.
    ///
    /// Two-hop launch: this process (the broker, real user) reads
    /// the credential then `CreateProcessWithLogonW`s `srt-win
    /// runner` under the `srt-sandbox` account. The runner builds a
    /// restricted token (LUA, Admins flipped deny-only, Medium IL,
    /// all privs stripped except SeChangeNotify), self-protects,
    /// assigns the child to a kill-on-close job with full UI
    /// lockdown, places it on a non-interactive desktop, applies
    /// process-mitigation policies + an explicit handle whitelist,
    /// and waits for it to exit. Propagates the child's exit code.
    ///
    /// The child inherits the runner's environment (= the sandbox
    /// user's `LOGON_WITH_PROFILE` defaults) with the `--env` overlay
    /// applied — proxy configuration is single-sourced by the caller
    /// (TS `generateProxyEnvVars`) and passed here via `--env`.
    ///
    /// Requires `srt-win install` to have provisioned the user;
    /// otherwise exits **15** (or, with `--allow-weak-sandbox`,
    /// runs the target UNSANDBOXED with a loud warning).
    Exec {
        /// Sublayer GUID under which the WFP filters were
        /// installed. Default is the compile-time constant (same
        /// as `srt-win install`). exec refuses to launch when no
        /// srt-win filter set is installed under this sublayer —
        /// the network fence is the load-bearing isolation
        /// boundary; without it the child has full egress.
        #[arg(long)]
        sublayer_guid: Option<String>,
        /// Skip the WFP filter-presence pre-flight. **Fail-open**
        /// — without filters the child has unrestricted network
        /// egress. Use ONLY when the network fence is provided by
        /// another mechanism (or is not required for the test).
        #[arg(long)]
        skip_wfp_check: bool,
        /// **Fail-open** dev/CI escape hatch: when the sandbox user
        /// is not provisioned, run the target as the CALLING user
        /// with NO sandbox (no token restriction, no WFP) and a
        /// loud stderr warning per exec, instead of exiting 15.
        /// NOT a security mode.
        #[arg(long)]
        allow_weak_sandbox: bool,
        /// Per-exec read-deny: add an additive `(D;OICI;FA;;;<sb>)`
        /// ACE for the sandbox user on `<PATH>` (and a parent
        /// `FILE_DELETE_CHILD` DENY) for the lifetime of this exec
        /// — under THIS process's PID as holder, released after the
        /// child exits. Repeatable. Same chokepoint as `acl stamp`;
        /// fails the exec if any path cannot be stamped (per-exec
        /// is "deny THIS one command", so a missing path is a
        /// caller error, not a skip).
        #[arg(long = "deny-read")]
        deny_read: Vec<String>,
        /// Per-exec write-deny — see `--deny-read`.
        #[arg(long = "deny-write")]
        deny_write: Vec<String>,
        /// `KEY=VALUE` pair overlaid on the sandbox-user runner's
        /// profile environment when building the child's env block.
        /// Repeatable. The broker forwards exactly these — it does
        /// NOT enumerate its own environment for proxy/CA vars; the
        /// caller (whose `generateProxyEnvVars` is the single
        /// source) passes them here explicitly.
        #[arg(long = "env", value_name = "KEY=VALUE")]
        env: Vec<String>,
        /// Target executable followed by its arguments. Use `--`
        /// to terminate srt-win's own option parsing.
        #[arg(
            trailing_var_arg = true,
            allow_hyphen_values = true,
            required = true,
            num_args = 1..,
        )]
        target: Vec<String>,
    },
    /// Inside-the-logon half of `exec`. Reads a length-prefixed
    /// `RunnerCmd` from stdin and dispatches as the current user —
    /// which, when launched by the broker via
    /// `CreateProcessWithLogonW`, is `srt-sandbox`. Not intended to
    /// be invoked directly.
    #[command(hide = true)]
    Runner,
}

#[derive(Subcommand)]
enum UserCmd {
    /// Print the sandbox user's provisioning state as JSON:
    /// `{user: {exists, sid?, group_exists, group_sid?,
    /// in_builtin_users, in_sandbox_group, hidden_from_logon},
    /// cred_present, marker_version?, marker_user_sid?,
    /// ca_cert_thumb?, ca_cert_pem?}`.
    Status,
    /// Print the sandbox user's decrypted password (and only the
    /// password) to stdout. The broker uses this for
    /// `CreateProcessWithLogonW`. Fails when run as the sandbox
    /// user itself — the state-DB directory carries an explicit
    /// DENY for `sandbox-runtime-users`, and machine-scope DPAPI
    /// is **not** a confidentiality boundary without that DENY.
    ReadCred,
    /// Install (or replace) the MITM CA in the **sandbox user's**
    /// `CurrentUser\Root` and record it in the state DB. The cert
    /// has a separate lifecycle from `srt-win install` — install
    /// provisions the account/filters and never touches the CA;
    /// this is the only command that sets it. Does NOT require
    /// elevation. Persistent until `srt-win uninstall`.
    TrustCa {
        /// PEM- or DER-encoded CA certificate file.
        #[arg(value_name = "PATH")]
        path: String,
    },
}

#[derive(Subcommand)]
enum AclCmd {
    /// Read `{denyRead:[…], denyWrite:[…]}` from stdin and add an
    /// additive `(D;OICI;mask;;;<sid>)` ACE for the sandbox user on
    /// each target plus a `(D;OICI;FILE_DELETE_CHILD;;;<sid>)` on
    /// the parent — NO PROTECTED rewrite, no SD snapshot.
    /// Refcounted per holder; `acl restore` removes the ACE when
    /// the last holder releases. Globs are rejected; directory
    /// targets get an `(OI)(CI)` inheriting ACE covering the
    /// subtree.
    Stamp {
        /// PID of the LONG-LIVED process that owns these ACEs —
        /// normally the Node host (sandbox-runtime), which calls
        /// `acl stamp` at initialize() and `acl restore` at reset()
        /// from a SEPARATE short-lived `srt-win` process. The ACE
        /// persists until this PID exits or restores. Required:
        /// the `srt-win acl` process exits immediately, so keying
        /// on its own PID would orphan the ACE instantly.
        #[arg(long)]
        holder_pid: u32,
        /// SID to deny — the dedicated sandbox user
        /// (`srt-win user status` → `marker_user_sid`).
        #[arg(long)]
        sandbox_user_sid: String,
    },
    /// Read `{read:[…], write:[…]}` from stdin and add an
    /// inheritable `(OI)(CI)` ALLOW ACE for `--sandbox-user-sid` on
    /// each path (`FILE_GENERIC_READ|EXECUTE` for `read`,
    /// `MODIFY_NO_FDC` for `write`). Additive — the path's
    /// existing DACL and inheritance are untouched. Refcounted per
    /// holder; `acl revoke` removes the ACE when the last holder
    /// releases.
    Grant {
        /// Holder PID (see `acl stamp`).
        #[arg(long)]
        holder_pid: u32,
        /// SID to grant — the dedicated sandbox user
        /// (`srt-win user status` → `marker_user_sid`).
        #[arg(long)]
        sandbox_user_sid: String,
    },
    /// Drop the holder's claim on every granted path; remove the
    /// sandbox-user ACE on any path whose refcount falls to zero.
    Revoke {
        #[arg(long)]
        holder_pid: u32,
        #[arg(long)]
        sandbox_user_sid: String,
        #[arg(long)]
        json: bool,
    },
    /// Drop the holder's claim on every DENY ACE it stamped;
    /// remove the sandbox-user ACE on any path whose refcount falls
    /// to zero.
    Restore {
        /// Holder PID whose stamps to release (see `acl stamp`).
        /// Must match the value passed at stamp time.
        #[arg(long)]
        holder_pid: u32,
        /// The sandbox user's SID — must match `acl stamp`.
        #[arg(long)]
        sandbox_user_sid: String,
        /// Emit a single JSON array of per-path
        /// `{path, status}` objects on stdout (exit 0 always); the
        /// host raises any error AFTER reading the array. Without
        /// this flag, the existing human-readable summary goes to
        /// stderr.
        #[arg(long)]
        json: bool,
    },
    /// Run crash-recovery only: prune dead holders, drop any
    /// orphaned sandbox-user ACEs.
    Recover {
        #[arg(long)]
        force: bool,
        /// Emit a single JSON array of per-path outcomes on stdout
        /// (see `acl restore --json`).
        #[arg(long)]
        json: bool,
    },
}

#[derive(serde::Deserialize, Default)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(not(windows), allow(dead_code))]
struct AclStampInput {
    #[serde(default)]
    deny_read: Vec<String>,
    #[serde(default)]
    deny_write: Vec<String>,
}

#[derive(serde::Deserialize, Default)]
#[cfg_attr(not(windows), allow(dead_code))]
struct AclGrantInput {
    #[serde(default)]
    read: Vec<String>,
    #[serde(default)]
    write: Vec<String>,
}

/// One per-path entry of `acl revoke --json` / `acl restore
/// --json`.
#[derive(serde::Serialize)]
#[cfg_attr(not(windows), allow(dead_code))]
struct AceReleaseEntry {
    path: String,
    status: &'static str,
}

/// Canonicalize `(paths, ace)` pairs for `acl grant`/`acl stamp`
/// (additive sandbox-user ACE). Per-path canonicalize failure is
/// soft (skipped, exit 2); a glob is a HARD error. Directory
/// targets are accepted (the inheritable ACE covers the subtree;
/// stamping a root is allowed because the additive ACE on `C:\` is
/// wide but not destructive — the user can remove it).
#[cfg(windows)]
#[allow(clippy::type_complexity)]
fn canonicalize_ace_targets(
    label: &str,
    inputs: &[(&[String], srt_win::acl::SbAce)],
) -> anyhow::Result<(Vec<(String, srt_win::acl::SbAce)>, Vec<(String, String)>)> {
    use anyhow::anyhow;
    use srt_win::acl;
    let mut targets = Vec::new();
    let mut bad_inputs = Vec::new();
    for (list, ace) in inputs {
        for p in *list {
            match acl::canonicalize_path(p) {
                Ok((canon, _is_dir)) => targets.push((canon, *ace)),
                Err(acl::CanonError::Glob) => {
                    return Err(anyhow!(
                        "Windows fs {label} requires explicit file                          or directory paths; got glob '{p}'."
                    ));
                }
                Err(acl::CanonError::Other(e)) => {
                    bad_inputs.push((p.clone(), format!("{e:#}")));
                }
            }
        }
    }
    Ok((targets, bad_inputs))
}

/// Drop-guarded per-exec restore. Constructed immediately after a
/// successful per-exec deny-ACE so EVERY exit path between stamp
/// and `process::exit` — `?`, panic, or normal return — runs the
/// matching release for `holder`. A leaked ACE is fail-closed and
/// crash-recovery reaps it once `holder` is observed dead by the
/// next `with_init_lock`, so `failed > 0` is logged but never
/// changes the child's exit code.
#[cfg(windows)]
struct PerExecRestore {
    holder: srt_win::state_db::HolderPid,
    sandbox_sid: String,
}

#[cfg(windows)]
impl Drop for PerExecRestore {
    fn drop(&mut self) {
        use srt_win::state_db;
        let (failed, err) = match state_db::with_init_lock(self.holder, None, false, |db| {
            db.release_aces(&self.sandbox_sid, state_db::KIND_DENY)
        }) {
            Ok(((_, failed), _)) => (failed, None),
            Err(e) => (0, Some(e)),
        };
        if failed > 0 {
            eprintln!(
                "srt-win: WARNING: per-exec restore left {failed}                  path(s) stamped (fail-closed) — see prior                  per-path warnings; `acl recover` will clear                  them once pid {} is dead",
                self.holder.0,
            );
        }
        if let Some(e) = err {
            eprintln!(
                "srt-win: WARNING: per-exec restore failed                  ({e:#}); leftover stamps stay fail-closed and                  are reaped by the next `acl` op once pid {} is                  dead",
                self.holder.0,
            );
        }
    }
}

#[derive(Subcommand)]
enum WfpCmd {
    /// Print WFP fence state as JSON: `{state, filters,
    /// port_range?, user_sid?}`. Filters are identified by their
    /// `providerData` tag, so only `--sublayer-guid` is relevant.
    Status {
        #[arg(long)]
        sublayer_guid: Option<String>,
    },
    /// Remove every srt-win-tagged WFP filter under the sublayer.
    /// Self-elevates via UAC if not already admin.
    Uninstall {
        #[arg(long)]
        sublayer_guid: Option<String>,
    },
}

#[cfg(windows)]
fn main() {
    if let Err(e) = run() {
        eprintln!("srt-win: error: {e:#}");
        std::process::exit(1);
    }
}

#[cfg(windows)]
fn run() -> anyhow::Result<()> {
    use anyhow::{Context, anyhow};
    use serde_json::json;
    use srt_win::wfp;

    let cli = Cli::parse();

    let resolve_sublayer = |s: &Option<String>| -> anyhow::Result<windows::core::GUID> {
        match s {
            Some(g) => wfp::parse_guid(g),
            None => Ok(wfp::DEFAULT_SUBLAYER_GUID),
        }
    };

    match cli.cmd {
        // ─── install / uninstall ───────────────────────────────────
        Cmd::Install {
            sublayer_guid,
            proxy_port_range,
            force,
        } => {
            if let Some(code) = maybe_self_elevate()? {
                std::process::exit(code);
            }
            let sl = resolve_sublayer(&sublayer_guid)?;
            let range = match &proxy_port_range {
                Some(s) => wfp::parse_port_range(s)
                    .with_context(|| format!("invalid --proxy-port-range '{s}'"))?,
                None => wfp::DEFAULT_PROXY_PORT_RANGE,
            };
            // Idempotency / conflict pre-check. With a DIFFERENT
            // port-range and no --force, refuse (exit 13) so an
            // unintended config drift surfaces instead of silently
            // overwriting. With the SAME range, only return early
            // when the install is COMPLETE — i.e. the sandbox
            // user is provisioned and the marker is current. A
            // partial install falls through and the (idempotent)
            // steps below complete it. A pre-existing install whose
            // tags lack a port_range (legacy) is treated as
            // "different" and requires --force.
            if !force
                && let Ok(st) = wfp::filter_status(&sl)
                && st.state == "installed"
            {
                let want = [range.0, range.1];
                if st.port_range == Some(want) {
                    use srt_win::{install, user};
                    let us = user::status()?;
                    let mv = install::read_setup()
                        .ok()
                        .flatten()
                        .map(|s| s.marker_version);
                    if us.exists && us.in_sandbox_group && mv == Some(install::SETUP_VERSION) {
                        eprintln!(
                            "srt-win: already installed (sublayer={sl:?}, \
                             port_range={}-{}, filters={}); no changes",
                            range.0, range.1, st.filters,
                        );
                        return Ok(());
                    }
                    eprintln!(
                        "srt-win: partial install detected \
                         (user_provisioned={}, marker_version={:?}) — \
                         completing",
                        us.exists, mv,
                    );
                    // Fall through; the steps are idempotent.
                }
                if st.port_range != Some(want) {
                    let have = st
                        .port_range
                        .map(|[l, h]| format!("{l}-{h}"))
                        .unwrap_or_else(|| "<unknown>".into());
                    eprintln!(
                        "srt-win: error: already installed under \
                         sublayer {sl:?} with port_range={have}; \
                         pass --force to replace, or run `srt-win \
                         uninstall` first."
                    );
                    std::process::exit(13);
                }
            }
            // Sandbox user account + credential file + setup marker
            // + user-SID-keyed WFP filters.
            let pu = match (|| -> anyhow::Result<srt_win::user::ProvisionedUser> {
                use srt_win::{install, user};
                let pu = user::provision().context("provision sandbox user")?;
                install::write_setup(&pu)
                    .context("write sandbox credential + setup marker to state DB")?;
                Ok(pu)
            })() {
                Ok(pu) => pu,
                Err(e) => {
                    eprintln!("srt-win: error: sandbox user step: {e:#}");
                    std::process::exit(14);
                }
            };
            if let Err(e) = wfp::install_filters(&sl, &pu.sid, range) {
                eprintln!("srt-win: error: WFP install: {e:#}");
                std::process::exit(12);
            }
            // Best-effort migration: a pre-v2-e install left the
            // legacy `sandbox-runtime-net` discriminator group.
            // Remove it now (idempotent on NERR_GroupNotFound).
            // Uninstall does the same; doing it here means the
            // upgrade path (re-run install) cleans up without a
            // separate uninstall step.
            let _ = srt_win::sam::delete_local_group("sandbox-runtime-net");
            eprintln!(
                "srt-win: installed (sublayer={sl:?}, \
                 proxy_port_range={}-{}, filters={})",
                range.0,
                range.1,
                wfp::FILTER_COUNT,
            );
            eprintln!(
                "srt-win: sandbox user '{}' provisioned (sid={}, \
                 group={} sid={})",
                pu.username,
                pu.sid,
                srt_win::user::SANDBOX_GROUP,
                pu.group_sid,
            );
        }
        Cmd::Uninstall {
            sublayer_guid,
            keep_user,
        } => {
            if let Some(code) = maybe_self_elevate()? {
                std::process::exit(code);
            }
            let sl = resolve_sublayer(&sublayer_guid)?;
            let n = wfp::uninstall_filters(&sl)?;
            let user_note = if keep_user {
                "Sandbox user kept (--keep-user)."
            } else {
                use srt_win::{install, user};
                install::clear_setup().context("clear credential + setup marker")?;
                user::deprovision().context("deprovision sandbox user")?;
                "Sandbox user, credential, and setup marker removed."
            };
            // Migration: best-effort remove the legacy
            // discriminator group if a prior install left it.
            // Idempotent on already-absent.
            let _ = srt_win::sam::delete_local_group("sandbox-runtime-net");
            eprintln!("srt-win: uninstalled ({n} filter(s) removed). {user_note}");
        }

        // ─── user ──────────────────────────────────────────────────
        Cmd::User {
            sub: UserCmd::Status,
        } => {
            use srt_win::{install, user};
            let st = user::status()?;
            let setup = install::read_setup().ok().flatten();
            let ca = install::read_ca_cert()?;
            let ca = ca.as_ref();
            println!(
                "{}",
                json!({
                    "user": st,
                    "cred_present": setup.is_some(),
                    "marker_version": setup.as_ref().map(|s| s.marker_version),
                    "marker_user_sid": setup.as_ref()
                        .map(|s| s.sandbox_user_sid.as_str()),
                    // The calling (real) user's SID — surfaced for
                    // diagnostics.
                    "real_user_sid": srt_win::sid::current_user_sid()?,
                    "ca_cert_thumb": ca.map(|c| c.thumb()).transpose()?,
                    "ca_cert_pem": ca.map(|c| c.to_pem()).transpose()?,
                })
            );
        }
        Cmd::User {
            sub: UserCmd::ReadCred,
        } => {
            let cred = srt_win::install::read_cred()?;
            // Password only, no trailing whitespace, so a caller
            // can capture stdout verbatim.
            print!("{}", cred.pw);
        }
        Cmd::User {
            sub: UserCmd::TrustCa { path },
        } => {
            use srt_win::install;
            let der = srt_win::cert_store::CertDer::from_pem_or_der(
                &std::fs::read(&path).with_context(|| format!("read CA cert '{path}'"))?,
            )
            .with_context(|| format!("decode CA cert '{path}'"))?;
            let cred = install::read_cred()?;
            install::trust_ca(&der, &cred)?;
            eprintln!(
                "srt-win: CA installed into sandbox-user Root \
                 (thumb={})",
                der.thumb()?,
            );
        }

        // ─── wfp ───────────────────────────────────────────────────
        Cmd::Wfp {
            sub: WfpCmd::Status { sublayer_guid },
        } => {
            let sl = resolve_sublayer(&sublayer_guid)?;
            let st = wfp::filter_status(&sl)?;
            println!("{}", serde_json::to_string(&st)?);
        }
        Cmd::Wfp {
            sub: WfpCmd::Uninstall { sublayer_guid },
        } => {
            if let Some(code) = maybe_self_elevate()? {
                std::process::exit(code);
            }
            let sl = resolve_sublayer(&sublayer_guid)?;
            let n = wfp::uninstall_filters(&sl)?;
            eprintln!("srt-win: removed {n} WFP filter(s)");
        }

        // ─── acl ───────────────────────────────────────────────────
        Cmd::Acl {
            sub:
                AclCmd::Stamp {
                    holder_pid,
                    sandbox_user_sid,
                },
        } => {
            // Deny is an additive DENY ACE for the sandbox user
            // (plus parent-FDC DENY) — same lifecycle as
            // `acl grant`, no PROTECTED rewrite.
            use srt_win::{acl, state_db};
            let holder = state_db::HolderPid(holder_pid);
            let mut buf = String::new();
            std::io::Read::read_to_string(&mut std::io::stdin(), &mut buf).context("read stdin")?;
            let input: AclStampInput = serde_json::from_str(&buf)
                .context("parse stdin JSON {denyRead:[…], denyWrite:[…]}")?;
            let (targets, bad_inputs) = canonicalize_ace_targets(
                "deny",
                &[
                    (&input.deny_read, acl::SbAce::Deny(acl::DenyMask::ReadDeny)),
                    (
                        &input.deny_write,
                        acl::SbAce::Deny(acl::DenyMask::WriteDeny),
                    ),
                ],
            )?;
            for (p, e) in &bad_inputs {
                eprintln!("srt-win: skipped: \'{p}\': {e}");
            }
            let ((witnesses, failed), report) =
                state_db::with_init_lock(holder, None, false, |db| {
                    db.apply_aces(&sandbox_user_sid, &targets)
                })?;
            let fresh = witnesses.iter().filter(|w| !w.already).count();
            eprintln!(
                "srt-win: acl stamp (deny-ace) — {} target(s) → {} \
                 ACE(s) ({} fresh{}{}); recovery pruned {} dead \
                 broker(s), revoked {} orphan ACE(s)",
                targets.len(),
                witnesses.len(),
                fresh,
                if !bad_inputs.is_empty() {
                    format!(", {} skipped", bad_inputs.len())
                } else {
                    String::new()
                },
                if failed > 0 {
                    format!(", {failed} FAILED — rolled back")
                } else {
                    String::new()
                },
                report.dead_brokers,
                report.aces_revoked,
            );
            if failed > 0 {
                return Err(anyhow!(
                    "{failed} of {} path(s) could not be stamped; \
                     batch rolled back",
                    targets.len(),
                ));
            }
            if !bad_inputs.is_empty() {
                eprintln!(
                    "srt-win: {} input path(s) skipped (see above); \
                     exiting 2 (partial)",
                    bad_inputs.len()
                );
                std::process::exit(2);
            }
        }
        Cmd::Acl {
            sub:
                AclCmd::Grant {
                    holder_pid,
                    sandbox_user_sid,
                },
        } => {
            use srt_win::{acl, state_db};
            let holder = state_db::HolderPid(holder_pid);
            let mut buf = String::new();
            std::io::Read::read_to_string(&mut std::io::stdin(), &mut buf).context("read stdin")?;
            let input: AclGrantInput =
                serde_json::from_str(&buf).context("parse stdin JSON {read:[…], write:[…]}")?;
            let (targets, bad_inputs) = canonicalize_ace_targets(
                "grant",
                &[
                    (&input.read, acl::SbAce::Grant(acl::GrantMask::ReadOnly)),
                    (&input.write, acl::SbAce::Grant(acl::GrantMask::Modify)),
                ],
            )?;
            for (p, e) in &bad_inputs {
                eprintln!("srt-win: skipped: \'{p}\': {e}");
            }
            let ((witnesses, failed), report) =
                state_db::with_init_lock(holder, None, false, |db| {
                    db.apply_aces(&sandbox_user_sid, &targets)
                })?;
            let fresh = witnesses.iter().filter(|w| !w.already).count();
            eprintln!(
                "srt-win: acl grant — {} path(s) ({} fresh, {} \
                 already held{}{}); recovery pruned {} dead \
                 broker(s), revoked {} orphan ACE(s)",
                targets.len(),
                fresh,
                witnesses.len() - fresh,
                if !bad_inputs.is_empty() {
                    format!(", {} skipped", bad_inputs.len())
                } else {
                    String::new()
                },
                if failed > 0 {
                    format!(", {failed} FAILED — rolled back")
                } else {
                    String::new()
                },
                report.dead_brokers,
                report.aces_revoked,
            );
            if failed > 0 {
                return Err(anyhow!(
                    "{failed} of {} path(s) could not be granted; \
                     batch rolled back",
                    targets.len(),
                ));
            }
            if !bad_inputs.is_empty() {
                eprintln!(
                    "srt-win: {} input path(s) skipped (see above); \
                     exiting 2 (partial)",
                    bad_inputs.len()
                );
                std::process::exit(2);
            }
        }
        Cmd::Acl {
            sub:
                AclCmd::Revoke {
                    holder_pid,
                    sandbox_user_sid,
                    json,
                },
        } => {
            use srt_win::state_db;
            let holder = state_db::HolderPid(holder_pid);
            let ((entries, failed), report) =
                state_db::with_init_lock(holder, None, false, |db| {
                    db.release_aces(&sandbox_user_sid, state_db::KIND_GRANT)
                })?;
            eprintln!(
                "srt-win: acl revoke — {} path(s){}; recovery \
                 revoked {} orphan grant(s)",
                entries.len(),
                if failed > 0 {
                    format!(", {failed} FAILED (ACE left in place)")
                } else {
                    String::new()
                },
                report.aces_revoked,
            );
            if json {
                let out: Vec<AceReleaseEntry> = entries
                    .iter()
                    .map(|(p, r)| AceReleaseEntry {
                        path: p.clone(),
                        status: r.as_str(),
                    })
                    .collect();
                serde_json::to_writer(std::io::stdout(), &out)
                    .context("write --json revoke result")?;
                println!();
            }
            if failed > 0 {
                return Err(anyhow!("acl revoke: {failed} path(s) could not be revoked"));
            }
        }
        Cmd::Acl {
            sub:
                AclCmd::Restore {
                    holder_pid,
                    sandbox_user_sid,
                    json,
                },
        } => {
            // Restore = release the holder\'s DENY ACEs (target +
            // parent-FDC) via walk-and-filter.
            use srt_win::state_db;
            let holder = state_db::HolderPid(holder_pid);
            let ((entries, failed), report) =
                state_db::with_init_lock(holder, None, false, |db| {
                    db.release_aces(&sandbox_user_sid, state_db::KIND_DENY)
                })?;
            eprintln!(
                "srt-win: acl restore (deny-ace) — {} ACE(s){}; \
                 recovery revoked {} orphan ACE(s)",
                entries.len(),
                if failed > 0 {
                    format!(", {failed} FAILED (ACE left in place)")
                } else {
                    String::new()
                },
                report.aces_revoked,
            );
            if json {
                let out: Vec<AceReleaseEntry> = entries
                    .iter()
                    .map(|(p, r)| AceReleaseEntry {
                        path: p.clone(),
                        status: r.as_str(),
                    })
                    .collect();
                serde_json::to_writer(std::io::stdout(), &out)
                    .context("write --json restore result")?;
                println!();
            }
            if failed > 0 {
                return Err(anyhow!(
                    "acl restore: {failed} path(s) could not be \
                     restored (ACE left, fail-closed)"
                ));
            }
        }
        Cmd::Acl {
            sub: AclCmd::Recover { force, json },
        } => {
            use srt_win::state_db;
            // recover only runs crash-recovery (holder-agnostic);
            // the holder PID is irrelevant, pass our own.
            let ((), report) = state_db::with_init_lock(
                state_db::HolderPid(std::process::id()),
                None,
                force,
                |_db| Ok(()),
            )?;
            eprintln!(
                "srt-win: acl recover — pruned {} dead broker(s), \
                 revoked {} orphan ACE(s)",
                report.dead_brokers, report.aces_revoked,
            );
            if json {
                println!(
                    "{}",
                    json!({
                        "deadBrokers": report.dead_brokers,
                        "acesRevoked": report.aces_revoked,
                    })
                );
            }
        }

        // ─── runner ────────────────────────────────────────────────
        Cmd::Runner => {
            let code = srt_win::runner::run()?;
            std::process::exit(code as i32);
        }

        // ─── exec ──────────────────────────────────────────────────
        Cmd::Exec {
            sublayer_guid,
            skip_wfp_check,
            allow_weak_sandbox,
            deny_read,
            deny_write,
            env,
            target,
        } => {
            use srt_win::install;

            // Credential + setup read happens FIRST so the
            // exit-15 fast-fail (not provisioned / stale cred) —
            // or the `--allow-weak-sandbox` unsandboxed escape —
            // fires before any WFP/ACL work.
            let (cred, sb_sid) = match install::read_cred().and_then(|c| {
                let s = install::read_setup()?
                    .ok_or_else(|| anyhow!("sandbox user not provisioned"))?;
                Ok((c, s.sandbox_user_sid))
            }) {
                Ok(v) => v,
                Err(e) if allow_weak_sandbox => {
                    eprintln!(
                        "srt-win: WARNING: --allow-weak-sandbox: \
                         sandbox user is not provisioned ({e:#}). \
                         Running '{}' UNSANDBOXED as the CALLING \
                         user — NO network fence, NO token \
                         restriction. This is a dev/CI escape \
                         hatch, NOT a security mode. Run `srt-win \
                         install` to provision the sandbox.",
                        target[0],
                    );
                    let st = std::process::Command::new(&target[0])
                        .args(&target[1..])
                        .status()
                        .with_context(|| format!("spawn '{}' (unsandboxed)", target[0]))?;
                    std::process::exit(st.code().unwrap_or(1));
                }
                Err(e) => {
                    eprintln!(
                        "srt-win: error: sandbox user not \
                         provisioned ({e:#}). Run `srt-win install` \
                         (one UAC prompt). Pass --allow-weak-sandbox \
                         to run UNSANDBOXED as a dev/CI escape."
                    );
                    std::process::exit(15);
                }
            };

            // WFP pre-flight. The TS host already gates on
            // `getWindowsWfpStatus().state == 'installed'`, but
            // `srt-win exec` invoked directly would otherwise
            // fail-open with no network fence at all.
            let sl = resolve_sublayer(&sublayer_guid)?;
            match wfp::filter_status(&sl) {
                Ok(s) if s.state == "installed" => {}
                Ok(s) if skip_wfp_check => {
                    eprintln!(
                        "srt-win: WARNING: --skip-wfp-check is set and \
                         WFP filters under sublayer {sl:?} are \
                         {} ({} filter(s)). The network fence is NOT \
                         in effect for this process tree.",
                        s.state, s.filters,
                    );
                }
                Ok(s) => {
                    return Err(anyhow!(
                        "WFP filters under sublayer {sl:?} are {} \
                         ({} filter(s)) — the network fence is not \
                         installed. Run `srt-win install`. Pass \
                         --skip-wfp-check to bypass.",
                        s.state,
                        s.filters,
                    ));
                }
                Err(e) if skip_wfp_check => {
                    eprintln!(
                        "srt-win: WARNING: --skip-wfp-check is set and \
                         WFP filter status could not be read ({e:#}); \
                         proceeding without verifying the network fence"
                    );
                }
                Err(e) => {
                    return Err(anyhow!(
                        "cannot verify WFP filter state under sublayer \
                         {sl:?}: {e:#}. Pass --skip-wfp-check to bypass."
                    ));
                }
            }

            // Per-exec file deny — `--deny-read`/`--deny-write`. The
            // session-level stamp (under `--holder-pid`) is applied
            // once at the host's `initialize()`; these flags add
            // PER-EXEC paths via the same additive DENY-ACE path as
            // session `acl stamp`, under THIS exec process's own
            // PID as a DISTINCT holder. Release downgrades the mask
            // from the remaining holders' MAX(want_mask). Any stamp
            // error (glob, canon-fail, apply-fail) FAILS the exec
            // rather than running the child with an incomplete deny
            // set.
            let per_exec_guard = if deny_read.is_empty() && deny_write.is_empty() {
                None
            } else {
                use srt_win::{acl, state_db};
                let own = state_db::HolderPid(std::process::id());
                let (targets, bad) = canonicalize_ace_targets(
                    "deny",
                    &[
                        (&deny_read, acl::SbAce::Deny(acl::DenyMask::ReadDeny)),
                        (&deny_write, acl::SbAce::Deny(acl::DenyMask::WriteDeny)),
                    ],
                )
                .context("per-exec --deny-*")?;
                if let Some((p, e)) = bad.first() {
                    return Err(anyhow!("per-exec --deny-*: '{p}': {e}"));
                }
                let n = targets.len();
                let ((_w, failed), _r) = state_db::with_init_lock(own, None, false, |db| {
                    db.apply_aces(&sb_sid, &targets)
                })
                .context("per-exec deny-ace")?;
                if failed > 0 {
                    return Err(anyhow!(
                        "per-exec deny: {failed} of {n} path(s) \
                         could not be stamped; rolled back"
                    ));
                }
                let guard = PerExecRestore {
                    holder: own,
                    sandbox_sid: sb_sid.clone(),
                };
                eprintln!(
                    "srt-win: per-exec deny (deny-ace): \
                     holder_pid={} → {n} target(s)",
                    own.0,
                );
                Some(guard)
            };

            // Self-protect the BROKER (real user) before the logon.
            // The runner self-protects too; this covers the
            // broker→child hop. `extra_allow = real-user SID` — the
            // child runs as `srt-sandbox`, so this ACE doesn't match
            // it; non-elevated real-user siblings can still
            // query/debug the broker. Best-effort.
            let real_user = srt_win::sid::current_user_sid()?;
            if let Err(e) = srt_win::self_protect::install_broker_dacl(Some(&real_user)) {
                eprintln!("srt-win: WARNING: install_broker_dacl: {e:#}");
            }
            // env_overlay = exactly what the caller passed via
            // `--env`. The broker does not enumerate its own
            // environment; the caller (whose proxy/CA-var builder
            // is the single source) supplies the full overlay
            // explicitly.
            let env_overlay: Vec<(String, String)> = env
                .iter()
                .map(|kv| {
                    kv.split_once('=')
                        .map(|(k, v)| (k.to_string(), v.to_string()))
                        .ok_or_else(|| {
                            anyhow!(
                                "--env value '{kv}' has no '=' \
                                 (expected KEY=VALUE)"
                            )
                        })
                })
                .collect::<anyhow::Result<_>>()?;
            eprintln!(
                "srt-win: launching runner as '{}' (overlay={} var(s))",
                cred.user,
                env_overlay.len(),
            );
            use srt_win::{logon, runner};
            let bytes = runner::encode_cmd(&runner::RunnerCmd::Exec(runner::RunnerSpec {
                argv: target,
                env_overlay,
            }))?;
            let cwd = std::env::current_dir()
                .ok()
                .and_then(|p| p.to_str().map(String::from));
            let code = logon::spawn_runner(&cred.user, &cred.pw, cwd.as_deref(), &bytes)?;
            // `cred` drops here → `SandboxCred::Drop` zeroes the
            // password. process::exit skips destructors, so the
            // per-exec restore guard's Drop must be explicit
            // BEFORE it.
            drop(per_exec_guard);
            std::process::exit(code as i32);
        }
    }
    Ok(())
}

#[cfg(windows)]
fn is_elevated() -> anyhow::Result<bool> {
    use anyhow::Context;
    use std::ffi::c_void;
    use std::mem::size_of;
    use windows::Win32::Foundation::{CloseHandle, HANDLE};
    use windows::Win32::Security::{
        GetTokenInformation, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation,
    };
    use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
    unsafe {
        let mut tok = HANDLE::default();
        OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut tok).context("OpenProcessToken")?;
        let mut elev = TOKEN_ELEVATION::default();
        let mut ret = 0u32;
        let r = GetTokenInformation(
            tok,
            TokenElevation,
            Some(&mut elev as *mut _ as *mut c_void),
            size_of::<TOKEN_ELEVATION>() as u32,
            &mut ret,
        );
        let _ = CloseHandle(tok);
        r.context("GetTokenInformation(TokenElevation)")?;
        Ok(elev.TokenIsElevated != 0)
    }
}

/// If not already elevated, re-launch ourselves with the same
/// argv via `ShellExecuteExW(verb="runas")` — one UAC prompt —
/// wait for the elevated child, and return its exit code. If
/// already elevated, returns `Ok(None)` and the caller proceeds
/// in-process. If the user cancels the UAC dialog
/// (`ERROR_CANCELLED`), exits with code **10** so the caller's
/// exit-code contract holds without the caller needing a
/// separate match.
///
/// The elevated child runs in its own (hidden) console, so its
/// stdout/stderr are NOT relayed to the parent. For
/// `install`/`uninstall` that's acceptable: the exit code is the
/// contract; the convenience commands' stderr is informational
/// only. Read-only subcommands (`wfp status`, `user status`,
/// `exec`) run as the broker and never self-elevate.
#[cfg(windows)]
fn maybe_self_elevate() -> anyhow::Result<Option<i32>> {
    use anyhow::Context;
    use srt_win::launch::quote_arg;
    use srt_win::util::wstr;
    use windows::Win32::Foundation::{CloseHandle, ERROR_CANCELLED, GetLastError};
    use windows::Win32::System::Threading::{GetExitCodeProcess, INFINITE, WaitForSingleObject};
    use windows::Win32::UI::Shell::{
        SEE_MASK_NO_CONSOLE, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW, ShellExecuteExW,
    };
    use windows::Win32::UI::WindowsAndMessaging::SW_HIDE;
    use windows::core::PCWSTR;

    if is_elevated()? {
        return Ok(None);
    }

    let exe = std::env::current_exe().context("current_exe")?;
    let exe_str = exe.to_str().ok_or_else(|| {
        anyhow::anyhow!(
            "current_exe path '{}' is not representable as UTF-8 \
             (contains unpaired surrogates); cannot self-elevate",
            exe.display()
        )
    })?;
    let exe_w = wstr(exe_str);
    // Rebuild the original argv (minus argv[0]) using
    // CommandLineToArgvW-compatible quoting so the elevated
    // child parses identically.
    let params: String = std::env::args()
        .skip(1)
        .map(|a| quote_arg(&a))
        .collect::<Vec<_>>()
        .join(" ");
    let params_w = wstr(&params);
    let verb_w = wstr("runas");

    let mut sei = SHELLEXECUTEINFOW {
        cbSize: std::mem::size_of::<SHELLEXECUTEINFOW>() as u32,
        fMask: SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NO_CONSOLE,
        lpVerb: PCWSTR(verb_w.as_ptr()),
        lpFile: PCWSTR(exe_w.as_ptr()),
        lpParameters: PCWSTR(params_w.as_ptr()),
        nShow: SW_HIDE.0,
        ..Default::default()
    };
    // SAFETY: sei is fully initialized; the wide-string buffers
    // outlive the call.
    let ok = unsafe { ShellExecuteExW(&mut sei) };
    if ok.is_err() {
        let err = unsafe { GetLastError() };
        if err == ERROR_CANCELLED {
            eprintln!("srt-win: UAC prompt cancelled by user");
            std::process::exit(10);
        }
        return Err(anyhow::anyhow!(
            "ShellExecuteExW(runas): {} ({}",
            std::io::Error::from_raw_os_error(err.0 as i32),
            err.0,
        ));
    }
    let h = sei.hProcess;
    if h.is_invalid() {
        return Err(anyhow::anyhow!(
            "ShellExecuteExW returned no process handle"
        ));
    }
    let wait = unsafe { WaitForSingleObject(h, INFINITE) };
    if wait == windows::Win32::Foundation::WAIT_FAILED {
        let err = std::io::Error::last_os_error();
        unsafe {
            let _ = CloseHandle(h);
        }
        return Err(anyhow::anyhow!(
            "WaitForSingleObject(elevated child): {err}"
        ));
    }
    let mut code: u32 = 1;
    unsafe {
        GetExitCodeProcess(h, &mut code).context("GetExitCodeProcess(elevated child)")?;
        let _ = CloseHandle(h);
    }
    // 259 (STILL_ACTIVE) after a successful wait is a real exit
    // code (the wait already proved the process exited), not the
    // still-running sentinel.
    Ok(Some(code as i32))
}

#[cfg(not(windows))]
fn main() {
    // The clap-derived structs above keep `clap` referenced; just
    // print the platform error.
    let _ = <Cli as clap::CommandFactory>::command();
    eprintln!("srt-win: Windows only");
    std::process::exit(2);
}
