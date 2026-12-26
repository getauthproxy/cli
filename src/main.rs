//! `authproxy` CLI binary entry.

use authproxy::cli::{run, Deps};
use authproxy::clock_now_ms;
use authproxy::httpcore::HttpRequest;
use authproxy::term::Term;
use authproxy::tls;
use authproxy::tunnel;
use authproxy::update;
use std::io::{BufRead, Write};

fn main() {
    let argv: Vec<String> = std::env::args().skip(1).collect();

    // `authproxy tunnel …` hands off to the separate connector before anything else runs
    // (no flag parsing, no config, no network), so no manifest command can shadow it.
    if tunnel::is_tunnel_invocation(&argv) {
        let err = |s: &str| eprintln!("{s}");
        std::process::exit(tunnel::run(&argv[1..], &err));
    }

    // Not for what never connects. What follows `--` belongs to another program.
    let mut own = argv.iter().take_while(|a| *a != "--");
    let offline = argv.is_empty()
        || matches!(argv[0].as_str(), "help" | "version")
        || own.any(|a| matches!(a.as_str(), "--help" | "-h" | "--version" | "-v"));
    if let Some(warning) = authproxy::proxy::settings().warning().filter(|_| !offline) {
        eprintln!("{warning}");
    }

    let current_exe = std::env::current_exe().ok();
    update::remove_stale_old_binary(current_exe.as_deref());

    // `authproxy update` (ADR-071): no config, no sign-in, only GitHub and this machine.
    if argv.first().map(String::as_str) == Some("update") {
        std::process::exit(run_update(&argv[1..], current_exe));
    }

    let out = |s: &str| {
        let mut o = std::io::stdout().lock();
        let _ = writeln!(o, "{s}");
    };
    let err = |s: &str| {
        let mut e = std::io::stderr().lock();
        let _ = writeln!(e, "{s}");
    };
    let sleep = |ms: u64| std::thread::sleep(std::time::Duration::from_millis(ms));
    let now = clock_now_ms;
    let transport = |req: &HttpRequest| tls::transport(req);
    let prompt = |question: &str| -> Option<String> {
        {
            let mut e = std::io::stderr().lock();
            let _ = write!(e, "{question}");
            let _ = e.flush();
        }
        let mut line = String::new();
        match std::io::stdin().lock().read_line(&mut line) {
            Ok(0) | Err(_) => None,
            Ok(_) => Some(line),
        }
    };
    let no_input = argv.iter().any(|a| a == "--no-input");

    let deps = Deps {
        transport: &transport,
        out: &out,
        err: &err,
        sleep: &sleep,
        now_ms: &now,
        prompt: &prompt,
        term: Term::detect(no_input),
        host: &authproxy::share::SystemHost,
        env: &|k: &str| std::env::var(k).ok(),
        read_input: &read_input,
    };

    std::process::exit(run(&argv, &deps));
}

/// A file or stdin named by a flag. Bounded, so that a wrong path (`@/dev/zero`) ends.
fn read_input(source: &authproxy::manifest::Source) -> std::io::Result<Vec<u8>> {
    use authproxy::manifest::Source;
    use std::io::Read;
    const MAX: u64 = 10 * 1024 * 1024;
    let mut bytes = Vec::new();
    match source {
        Source::File(path) => std::fs::File::open(path)?
            .take(MAX + 1)
            .read_to_end(&mut bytes)?,
        Source::Stdin => std::io::stdin()
            .lock()
            .take(MAX + 1)
            .read_to_end(&mut bytes)?,
    };
    if bytes.len() as u64 > MAX {
        return Err(std::io::Error::other("it is larger than 10 MB"));
    }
    Ok(bytes)
}

fn run_update(args: &[String], current_exe: Option<std::path::PathBuf>) -> i32 {
    use authproxy::term::Term;
    let out = |s: &str| println!("{s}");
    let err = |s: &str| eprintln!("{s}");
    let prompt = |question: &str| -> Option<String> {
        eprint!("{question}");
        let _ = std::io::stderr().flush();
        let mut line = String::new();
        match std::io::stdin().lock().read_line(&mut line) {
            Ok(0) | Err(_) => None,
            Ok(_) => Some(line),
        }
    };
    let get = |req: &HttpRequest| tls::update_transport(req);
    let fetch = |req: &HttpRequest, max: usize| tls::fetch_bytes(req, max);
    let env = |k: &str| std::env::var(k).ok();
    let find_program = |name: &str| {
        tunnel::find_program_in_path(
            name,
            std::env::var_os("PATH").as_deref(),
            &tunnel::is_runnable_file,
        )
    };
    let version = authproxy::config::cli_version();
    let deps = update::UpdateDeps {
        get: &get,
        fetch: &fetch,
        out: &out,
        err: &err,
        prompt: &prompt,
        interactive: Term::detect(false).interactive,
        env: &env,
        this: update::CLI,
        companion: Some(update::CONNECTOR),
        current_exe,
        cli_version: &version,
        find_program: &find_program,
        run: &update::system_run,
        version_of: &update::system_version_of,
        target: update::target_triple(update::running_under_rosetta()),
    };
    update::run(args, &deps)
}
