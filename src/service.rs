use std::ffi::OsString;
use std::path::PathBuf;
use std::sync::OnceLock;
use std::time::Duration;

use tokio::sync::watch;
use windows_service::service::{
    ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus, ServiceType,
};
use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
use windows_service::{define_windows_service, service_dispatcher};

use crate::config::AppConfig;
use crate::ssh_server::run_ssh_server;
use crate::win_auth;
use crate::{log_err, log_info};

pub const SERVICE_NAME: &str = "rsshd";

static CONFIG_PATH: OnceLock<PathBuf> = OnceLock::new();

pub fn start_windows_service(config_path: PathBuf) -> anyhow::Result<()> {
    let _ = CONFIG_PATH.set(config_path);
    service_dispatcher::start(SERVICE_NAME, ffi_service_main)
        .map_err(|e| anyhow::anyhow!("service_dispatcher::start failed: {e}"))
}

define_windows_service!(ffi_service_main, service_main);

fn service_main(_args: Vec<OsString>) {
    if let Err(e) = run_service_inner() {
        log_err!("service_main fatal error: {e:#}");
    }
}

fn run_service_inner() -> anyhow::Result<()> {
    let cfg_path = CONFIG_PATH
        .get()
        .cloned()
        .unwrap_or_else(|| PathBuf::from(AppConfig::DEFAULT_PATH));
    let cfg = AppConfig::load(&cfg_path)?;
    crate::log::init(&cfg.log_dir, false);
    log_info!(
        "=== rsshd Windows Service starting (config={}) ===",
        cfg_path.display()
    );

    let (stop_tx, stop_rx) = watch::channel(false);
    let event_handler = move |control| match control {
        ServiceControl::Stop | ServiceControl::Shutdown => {
            log_info!("SCM control received: {control:?}");
            let _ = stop_tx.send(true);
            ServiceControlHandlerResult::NoError
        }
        ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
        _ => ServiceControlHandlerResult::NotImplemented,
    };

    let status_handle = service_control_handler::register(SERVICE_NAME, event_handler)?;
    let _ = status_handle.set_service_status(ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: ServiceState::StartPending,
        controls_accepted: ServiceControlAccept::empty(),
        exit_code: ServiceExitCode::Win32(0),
        checkpoint: 1,
        wait_hint: Duration::from_secs(10),
        process_id: None,
    });

    win_auth::enable_required_privileges();

    let status_for_bound = status_handle;
    let on_bound: Box<dyn FnOnce() + Send> = Box::new(move || {
        let _ = status_for_bound.set_service_status(ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: ServiceState::Running,
            controls_accepted: ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN,
            exit_code: ServiceExitCode::Win32(0),
            checkpoint: 0,
            wait_hint: Duration::default(),
            process_id: None,
        });
        log_info!("SCM reported SERVICE_RUNNING");
    });

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;

    let run_res = rt.block_on(run_ssh_server(cfg, stop_rx, Some(on_bound)));

    let exit_code = match run_res {
        Ok(()) => {
            log_info!("rsshd stopped cleanly");
            ServiceExitCode::Win32(0)
        }
        Err(ref e) => {
            log_err!("rsshd exited with error: {e:#}");
            ServiceExitCode::Win32(1)
        }
    };

    let _ = status_handle.set_service_status(ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: ServiceState::Stopped,
        controls_accepted: ServiceControlAccept::empty(),
        exit_code,
        checkpoint: 0,
        wait_hint: Duration::default(),
        process_id: None,
    });

    run_res
}
