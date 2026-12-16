use std::path::PathBuf;

use rsshd::config::AppConfig;
use rsshd::log;
use rsshd::policy::{build_russh_config, parse_pty_helper_args};

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if let Some(handles) = parse_pty_helper_args(&args) {
        std::process::exit(run_pty_helper_platform(handles));
    }
    let mut console = false;
    let mut check_config = false;
    let mut show_version = false;
    let mut config_path = PathBuf::from(AppConfig::DEFAULT_PATH);

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--console" => console = true,
            "--check-config" => check_config = true,
            "--version" | "-V" => show_version = true,
            "--config" => {
                if let Some(p) = args.get(i + 1) {
                    config_path = PathBuf::from(p);
                    i += 1;
                }
            }
            _ => {}
        }
        i += 1;
    }

    if show_version {
        println!("rsshd {}", env!("CARGO_PKG_VERSION"));
        return;
    }

    if check_config {
        match AppConfig::load(&config_path) {
            Ok(cfg) => {
                log::init(&cfg.log_dir, true);
                match build_russh_config(&cfg) {
                    Ok(_) => {
                        println!(
                            "OK: listen={} shell={} sftp={}",
                            cfg.listen_addr, cfg.default_shell, cfg.sftp_server
                        );
                        std::process::exit(0);
                    }
                    Err(e) => {
                        eprintln!("CONFIG ERROR: {e:#}");
                        std::process::exit(1);
                    }
                }
            }
            Err(e) => {
                eprintln!("CONFIG LOAD ERROR: {e:#}");
                std::process::exit(1);
            }
        }
    }

    run_platform(console, config_path);
}

#[cfg(windows)]
fn run_pty_helper_platform(handles: rsshd::policy::PtyHelperHandles) -> i32 {
    rsshd::win_proc::run_pty_helper(handles)
}

#[cfg(not(windows))]
fn run_pty_helper_platform(_handles: rsshd::policy::PtyHelperHandles) -> i32 {
    eprintln!("--pty-helper is only supported on Windows.");
    2
}

#[cfg(windows)]
fn run_platform(console: bool, config_path: PathBuf) {
    if console {
        let cfg = match AppConfig::load(&config_path) {
            Ok(c) => c,
            Err(e) => {
                eprintln!("failed to load config {}: {e:#}", config_path.display());
                std::process::exit(1);
            }
        };
        log::init(&cfg.log_dir, true);
        rsshd::win_auth::enable_required_privileges();
        let (_tx, rx) = tokio::sync::watch::channel(false);
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .expect("tokio runtime");
        if let Err(e) = rt.block_on(rsshd::ssh_server::run_ssh_server(cfg, rx, None)) {
            rsshd::log_err!("console server error: {e:#}");
            std::process::exit(1);
        }
        return;
    }

    if let Err(e) = rsshd::service::start_windows_service(config_path) {
        eprintln!("rsshd service start failed (pass --console for interactive mode): {e:#}");
        std::process::exit(1);
    }
}

#[cfg(not(windows))]
fn run_platform(_console: bool, _config_path: PathBuf) {
    eprintln!(
        "rsshd daemon mode targets Windows (x86_64/aarch64). Use --check-config or --version on non-Windows hosts."
    );
    std::process::exit(2);
}
