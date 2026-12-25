//! rda entry point: parse → settings and workspace → run → print.

use std::io::Write;

use rda::app::App;
use rda::cli;
use rda::cmds::{self, Sessions};
use rda::error::{Error, exitcode};
use rda::session::{printable, say};

/// A large answer is a tree of small allocations (300 000 rows: about two
/// million): mimalloc parses, renders and frees it a fifth faster than the
/// system's malloc, freeing it three times faster.
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

fn main() {
    if let Ok(spec) = std::env::var(rda::background::ENV) {
        // SAFETY: before any thread; the jobs it starts don't inherit it.
        unsafe { std::env::remove_var(rda::background::ENV) };
        std::process::exit(rda::background::run(&spec));
    }
    let cli = cli::parse();
    std::process::exit(run(cli));
}

fn run(cli: cli::Cli) -> i32 {
    let app = match App::new(cli) {
        Ok(a) => a,
        Err(e) => {
            error(&e.to_string(), &[]);
            return e.exit_code();
        }
    };
    let mut sessions = Sessions::default();
    let result = cmds::run(&app, &mut sessions);
    // Print first; the leases are released after (at exit of this scope).
    let result = match result {
        Err(Error::Cut { rows, why }) => {
            let mut stdout = std::io::stdout().lock();
            let _ = stdout
                .write_all(rows.as_bytes())
                .and_then(|()| stdout.flush()); // its reader gone: the error says the rest
            rda::session::notes_after();
            Err(*why)
        }
        r => r,
    };
    match result {
        Ok(out) => {
            // `rda … | head` closes the pipe early: not an error.
            let mut stdout = std::io::stdout().lock();
            match stdout
                .write_all(out.as_bytes())
                .and_then(|()| stdout.flush())
            {
                Ok(()) => {
                    rda::session::notes_after();
                    exitcode::OK
                }
                Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => exitcode::OK,
                Err(e) => {
                    error(&format!("write stdout: {e}"), &[]);
                    exitcode::RUNTIME
                }
            }
        }
        Err(e) => {
            match &e {
                Error::Remote(r) => match (
                    where_else(&app, r)
                        .or_else(|| missed(&r.msg).and_then(|w| app.database_tip(w))),
                    app.implicit_db(),
                ) {
                    (Some(h), _) => error(&r.msg, &[h]),
                    (None, Some(d)) if r.code == "not_found" => {
                        let mut tips = tips(r.hint.as_deref());
                        tips.push(format!(
                            "in {d}, the workspace default (-d picks another database)"
                        ));
                        error(&r.msg, &tips);
                    }
                    (None, _) => error(&r.msg, &tips(r.hint.as_deref())),
                },
                Error::Busy { msg, tips } => error(msg, tips),
                e => error(&e.to_string(), &[]),
            }
            e.exit_code()
        }
    }
}

/// `error: MSG`, then a `tip:` line for each way on, as clap prints its
/// errors; colored on a terminal.
fn error(msg: &str, tips: &[String]) {
    use std::io::IsTerminal;
    let color = std::io::stderr().is_terminal() && std::env::var_os("NO_COLOR").is_none();
    let (err, tip) = if color {
        (*cli::STYLES.get_error(), *cli::STYLES.get_valid())
    } else {
        Default::default()
    };
    let mut out = format!("{err}error:{err:#} {}\n", printable(msg));
    for t in tips {
        out.push_str(&format!("  {tip}tip:{tip:#} {}\n", printable(t)));
    }
    say(&out);
}

/// A hint's lines, a `tip:` each (`rda py`'s names near a wrong one).
fn tips(hint: Option<&str>) -> Vec<String> {
    hint.into_iter()
        .flat_map(str::lines)
        .map(str::to_string)
        .collect()
}

/// The target a "no address or name matches 'X'" error names.
fn missed(msg: &str) -> Option<&str> {
    let q = msg.strip_prefix("no address or name matches ")?;
    q.strip_circumfix('\'', '\'')
        .or_else(|| q.strip_circumfix('"', '"'))
}

/// An address this database doesn't map, that another of the workspace's
/// does: say which (the command is not rerouted).
fn where_else(app: &App, r: &rda::error::Remote) -> Option<String> {
    if r.code != "not_mapped" {
        return None;
    }
    let addr = u64::from_str_radix(r.address.as_deref()?, 16).ok()?;
    let db = app.db().ok()?;
    rda::cmds::open::map_hint(app, &db.idb, addr)
}
