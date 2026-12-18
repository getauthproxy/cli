//! `authproxy` CLI binary entry.

use authproxy::cli::{run, Deps};
use authproxy::clock_now_ms;
use authproxy::httpcore::HttpRequest;
use authproxy::term::Term;
use authproxy::tls;
use authproxy::tunnel;
use std::io::{BufRead, Write};

fn main() {
    let argv: Vec<String> = std::env::args().skip(1).collect();

    // `authproxy tunnel …` hands off to the separate connector before anything else runs
    // (no flag parsing, no config, no network), so no manifest command can shadow it.
    if tunnel::is_tunnel_invocation(&argv) {
        let err = |s: &str| eprintln!("{s}");
        std::process::exit(tunnel::run(&argv[1..], &err));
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
    };

    std::process::exit(run(&argv, &deps));
}
