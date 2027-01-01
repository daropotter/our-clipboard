#[cfg(feature = "clipboard")]
use our_clipboard::clipboard::TextClipboard;
use std::process::ExitCode;

#[cfg(feature = "clipboard")]
const HELP: &str = "Our Clipboard — early development

Usage: our-clipboard <COMMAND>

Commands:
  doctor      Report runtime platform information
  doctor --clipboard
              Initialize the clipboard backend without reading or writing text
  clipboard-probe --replace-clipboard
              Replace the clipboard with synthetic text and verify access
  watch-probe --observe-clipboard <seconds>
              Count native clipboard notifications without reading text (1-60 seconds)
  pilot --replace-clipboard --relay wss://HOST/our-clipboard/v1 ...
              Outbound-only interactive pilot; see docs/OUTBOUND-PILOT.md
  client run --replace-clipboard --config FILE
              Keep one approved pair connected in the foreground; see docs/CLIENT.md
  client status|pause|resume|stop [--profile PROFILE] [--json]
              Ask or control the running client of a profile
  client relay set|show|forget
              Saved relay address; token in the system credential store
  client consent grant|show|revoke
              Remembered clipboard consent for `client run`
  client autostart enable|status|disable
              Start `client run` at login of this user
  pilot --replace-clipboard --ssh <user@host> --remote-program <absolute-path>
              Optional SSH pilot; requires explicit clock bounds (see README)
  state-probe      Check temporary durable counters across restart
  freshness-probe  Check suspend-aware clocks and synthetic age decisions
  envelope-probe   Check synthetic signed envelopes and replay filtering
  relay-check --relay URL [--relay-ca FILE]
              Check outbound WSS/TLS/access only; no clipboard or peer pairing
  relay --listen IP:PORT --tls-cert FILE --tls-key FILE
              Headless WSS relay; requires OUR_CLIPBOARD_RELAY_TOKEN
  transport-probe
              Check synthetic mutual TLS over direct and relayed loopback connections
  help        Show this help
  --version   Show version

Interactive SSH synchronization is available through the opt-in pilot; see docs/PILOT.md.";

#[cfg(not(feature = "clipboard"))]
const HELP: &str = "Our Clipboard — headless transport prototype

Usage: our-clipboard <COMMAND>

Commands:
  doctor           Report runtime platform information
  state-probe      Check temporary durable counters across restart
  freshness-probe  Check suspend-aware clocks and synthetic age decisions
  envelope-probe   Check synthetic signed envelopes and replay filtering
  relay-check --relay URL [--relay-ca FILE]
              Check outbound WSS/TLS/access only; no clipboard or peer pairing
  relay --listen IP:PORT --tls-cert FILE --tls-key FILE
              Headless WSS relay; requires OUR_CLIPBOARD_RELAY_TOKEN
  transport-probe  Check synthetic mutual TLS over direct and relayed loopback connections
  help             Show this help
  --version        Show version

Clipboard integration is disabled. Synchronization is not implemented yet.";

fn help() -> String {
    let mut text = HELP.to_owned();
    if cfg!(all(
        feature = "clipboard",
        any(target_os = "macos", target_os = "linux", windows)
    )) {
        text.push_str("\n  doctor --session  Read local session state without clipboard access");
        text.push_str("\n  doctor --session --watch --duration SECONDS [--json]\n              Print session state transitions for 1-3600 seconds");
    }
    if cfg!(feature = "clipboard") {
        text.push_str("\n  pilot --config FILE --replace-clipboard  Run trusted launch settings\n  pilot config-check --file FILE           Validate settings without starting a pilot\n  pilot preflight --file FILE              Check local credentials/trust without transport or clipboard");
    }
    if cfg!(feature = "os-keyring") {
        text.push_str("\n\nIdentity (system credential store, or an explicit owner-only key file):\n  identity init [--profile name] [--key-file FILE]\n  identity show [--profile name]\n  peer --help    Explicit local peer trust/show commands; EXPERIMENTAL upgrade to a group");
        text.push_str(
            "\n  group --help   EXPERIMENTAL group of devices: create, show, remove, leave, notify\n  pair --help    EXPERIMENTAL adding of a device to a group with a six-digit code",
        );
    }
    text
}

#[cfg(feature = "os-keyring")]
fn identity_command(args: &[&str]) -> Result<String, &'static str> {
    const USAGE: &str = "Usage: our-clipboard identity init [--profile name] [--key-file FILE] | identity show [--profile name]";
    let mut action = None;
    let mut profile = None;
    let mut key_file = None;
    let mut rest = args;
    while let Some((&argument, tail)) = rest.split_first() {
        rest = tail;
        match argument {
            "--help" | "-h" if args.len() == 1 => return Ok(USAGE.into()),
            "init" | "show" if action.is_none() => action = Some(argument),
            "--profile" if profile.is_none() => {
                let Some((&value, tail)) = rest.split_first() else {
                    return Err(USAGE);
                };
                if value.starts_with('-') {
                    return Err(USAGE);
                }
                profile = Some(value);
                rest = tail;
            }
            "--key-file" if key_file.is_none() => {
                let Some((&value, tail)) = rest.split_first() else {
                    return Err(USAGE);
                };
                if value.starts_with('-') {
                    return Err(USAGE);
                }
                key_file = Some(std::path::PathBuf::from(value));
                rest = tail;
            }
            _ => return Err(USAGE),
        }
    }
    let action = action.ok_or(USAGE)?;
    if action == "show" && key_file.is_some() {
        return Err(
            "identity show reads the key file binding from the profile; --key-file is only for init.",
        );
    }
    our_clipboard::identity::manage(action, profile.unwrap_or("default"), key_file.as_deref())
        .map_err(|error| error.message())
}

fn relay_check(url: &str, ca: Option<&str>) -> Result<String, &'static str> {
    use our_clipboard::transport::outbound::{self, AccessToken};
    let token = AccessToken::from_env().map_err(|e| e.message())?;
    let roots = outbound::relay_roots(ca.map(std::path::Path::new)).map_err(|e| e.message())?;
    outbound::check_relay(url, &token, roots).map_err(|e| e.message())?;
    Ok(
        "Relay WSS/TLS/access check passed. Peer trust and clipboard delivery were not tested."
            .into(),
    )
}

fn run(args: &[String]) -> Result<String, &'static str> {
    match args
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .as_slice()
    {
        [] | ["help"] | ["--help"] | ["-h"] => Ok(help()),
        ["--version"] | ["-V"] => Ok(format!("our-clipboard {}", env!("CARGO_PKG_VERSION"))),
        #[cfg(feature = "clipboard")]
        ["pilot", rest @ ..] => our_clipboard::transport::run_pilot(
            &rest.iter().map(|s| s.to_string()).collect::<Vec<_>>(),
        ),
        #[cfg(feature = "clipboard")]
        ["client", rest @ ..] => our_clipboard::client::run(
            &rest.iter().map(|s| s.to_string()).collect::<Vec<_>>(),
        ),
        #[cfg(feature = "clipboard")]
        ["clipboard-probe", "--replace-clipboard"] => clipboard_probe(),
        #[cfg(feature = "clipboard")]
        ["watch-probe", "--observe-clipboard", seconds] => watch_probe(seconds),
        #[cfg(feature = "clipboard")]
        ["doctor", "--clipboard"] => clipboard_doctor(),
        #[cfg(feature = "os-keyring")]
        ["peer", rest @ ..] => our_clipboard::peer_trust::run(&rest.iter().map(|s| s.to_string()).collect::<Vec<_>>()),
        #[cfg(feature = "os-keyring")]
        ["group", rest @ ..] => our_clipboard::membership::cli::run(&rest.iter().map(|s| s.to_string()).collect::<Vec<_>>()),
        #[cfg(feature = "os-keyring")]
        ["pair", rest @ ..] => our_clipboard::pairing::cli::run(&rest.iter().map(|s| s.to_string()).collect::<Vec<_>>()),
        #[cfg(feature = "os-keyring")]
        ["identity", rest @ ..] => identity_command(rest),
        #[cfg(all(feature = "clipboard", target_os = "macos"))]
        ["doctor", "--session"] => our_clipboard::transport::macos_session_probe(),
        #[cfg(all(feature = "clipboard", target_os = "linux"))]
        ["doctor", "--session"] => our_clipboard::transport::logind_session_probe(),
        #[cfg(all(feature = "clipboard", windows))]
        ["doctor", "--session"] => our_clipboard::transport::windows_session_probe(),
        #[cfg(all(
            feature = "clipboard",
            any(target_os = "macos", target_os = "linux", windows)
        ))]
        ["doctor", "--session", "--watch", rest @ ..] => our_clipboard::transport::session_watch(
            &rest.iter().map(|s| s.to_string()).collect::<Vec<_>>(),
        ),
        ["state-probe"] => {
            our_clipboard::freshness::durable_probe().map_err(|error| error.message())
        }
        ["freshness-probe"] => our_clipboard::freshness::probe().map_err(|error| error.message()),
        ["envelope-probe"] => our_clipboard::events::probe().map_err(|error| error.message()),
        ["relay-check", "--help"] => Ok("Usage: our-clipboard relay-check --relay wss://HOST/our-clipboard/v1 [--relay-ca CA.pem]\nRequires OUR_CLIPBOARD_RELAY_TOKEN. Checks outer WSS, hostname/certificate and transport access only; no clipboard, peer authentication or room reservation.".into()),
        ["relay-check", "--relay", url] => relay_check(url, None),
        ["relay-check", "--relay", url, "--relay-ca", ca] => relay_check(url, Some(ca)),
        ["relay","--help"]=>Ok("Usage: our-clipboard relay --listen IP:PORT --tls-cert CERT.pem --tls-key KEY.pem\nRequires OUR_CLIPBOARD_RELAY_TOKEN; run on a separate reachable server, never on an outbound-only endpoint.".into()),
        ["relay","--listen",address,"--tls-cert",cert,"--tls-key",key]=>{
            use our_clipboard::transport::outbound::{self,AccessToken};
            let listen=address.parse().map_err(|_|"Invalid relay listen address.")?;
            let token=AccessToken::from_env().map_err(|e|e.message())?;
            outbound::serve(listen,std::path::Path::new(cert),std::path::Path::new(key),token).map_err(|e|e.message())?;
            Ok(String::new())
        }
        ["transport-probe"] => our_clipboard::transport::probe(),
        ["doctor"] => Ok(format!(
            "OS: {}\nArchitecture: {}\nSynchronization: {}",
            std::env::consts::OS,
            std::env::consts::ARCH,
            if cfg!(all(feature = "clipboard", windows)) {
                "supervised relay pilot available"
            } else if cfg!(feature = "clipboard") {
                "supervised relay/SSH pilot available"
            } else {
                "clipboard integration disabled"
            }
        )),
        _ => Err("Unknown command or unexpected arguments. Run 'our-clipboard help'."),
    }
}

#[cfg(feature = "clipboard")]
fn watch_probe(seconds: &str) -> Result<String, &'static str> {
    use std::{
        io::Write,
        time::{Duration, Instant},
    };
    let seconds = seconds
        .parse::<u64>()
        .ok()
        .filter(|s| (1..=60).contains(s))
        .ok_or("Watch duration must be an integer from 1 to 60 seconds.")?;
    let mut watcher = our_clipboard::watch::Watcher::new()?;
    println!(
        "Watching: {}. Clipboard contents are never read.",
        watcher.backend_name()
    );
    std::io::stdout()
        .flush()
        .map_err(|_| "Could not write watch status.")?;
    let deadline = Instant::now() + Duration::from_secs(seconds);
    let mut count = 0_u64;
    while let Some(remaining) = deadline.checked_duration_since(Instant::now()) {
        if watcher.wait(remaining)? {
            count += 1;
        }
    }
    Ok(format!(
        "Clipboard notifications: {count}. Synchronization is not implemented."
    ))
}

#[cfg(feature = "clipboard")]
fn clipboard_doctor() -> Result<String, &'static str> {
    let clipboard = TextClipboard::new()?;
    Ok(format!(
        "OS: {}\nArchitecture: {}\nClipboard backend: {}\nBackend initialization: passed\nRead/write verification: not performed\nSynchronization: not implemented",
        std::env::consts::OS,
        std::env::consts::ARCH,
        clipboard.backend_name()
    ))
}

#[cfg(feature = "clipboard")]
fn clipboard_probe() -> Result<String, &'static str> {
    // Never read the user's old clipboard or include backend errors in logs.
    let mut clipboard = TextClipboard::new()?;
    let text = "Our Clipboard synthetic probe\nZażółć gęślą jaźń 🦀";
    clipboard.set_text(text)?;
    let observed = clipboard.get_text()?;
    if observed != text {
        return Err("Clipboard verification failed; contents are omitted.");
    }
    Ok(format!(
        "Synthetic clipboard round trip passed ({}). Synchronization is not implemented.",
        clipboard.backend_name()
    ))
}

fn main() -> ExitCode {
    let args: Vec<_> = std::env::args().skip(1).collect();
    #[cfg(feature = "clipboard")]
    if let [client, rest @ ..] = args.as_slice()
        && client == "client"
        && let Some(code) = our_clipboard::client::control_command(rest)
    {
        return ExitCode::from(code);
    }
    match run(&args) {
        Ok(output) => {
            if !output.is_empty() {
                println!("{output}");
            }
            ExitCode::SUCCESS
        }
        Err(message) => {
            eprintln!("{message}");
            ExitCode::from(2)
        }
    }
}
