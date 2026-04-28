mod core;
#[cfg(windows)]
mod driver_comms;
mod realtime;

use anyhow::Result;
use tracing::info;
use tracing_subscriber::EnvFilter;

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().collect();
    let dev   = args.iter().any(|a| a == "--dev" || a == "-d");
    let inst  = args.iter().any(|a| a == "install");
    let uninst= args.iter().any(|a| a == "uninstall");

    #[cfg(windows)]
    {
        if inst   { return windows::install_service(); }
        if uninst { return windows::uninstall_service(); }
    }

    init_logging(dev)?;

    if dev {
        info!("ShieldAV service v{} — dev mode", env!("CARGO_PKG_VERSION"));
        core::ServiceCore::new()?.run()
    } else {
        #[cfg(windows)]
        return windows::run_as_service();

        #[cfg(not(windows))]
        {
            info!("ShieldAV service v{}", env!("CARGO_PKG_VERSION"));
            core::ServiceCore::new()?.run()
        }
    }
}

fn init_logging(verbose: bool) -> Result<()> {
    let filter = if verbose { "debug" } else { "info" };
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::new(filter))
        .with_target(false)
        .with_ansi(false)
        .init();
    Ok(())
}

#[cfg(windows)]
mod windows {
    use anyhow::Result;
    use std::ffi::OsString;
    use std::time::Duration;
    use tracing::info;
    use windows_service::{
        define_windows_service, service_dispatcher,
        service::{
            ServiceControl, ServiceControlAccept, ServiceExitCode,
            ServiceState, ServiceStatus, ServiceType,
        },
        service_control_handler::{self, ServiceControlHandlerResult},
        service_manager::{ServiceManager, ServiceManagerAccess},
        service::{ServiceAccess, ServiceStartType, ServiceErrorControl, ServiceInfo},
    };

    const SERVICE_NAME: &str = "ShieldAV";
    const SERVICE_DISPLAY: &str = "ShieldAV Antivirus";

    pub fn install_service() -> Result<()> {
        let manager = ServiceManager::local_computer(
            None::<&str>,
            ServiceManagerAccess::CREATE_SERVICE,
        )?;

        let exe = std::env::current_exe()?;
        let info = ServiceInfo {
            name:             OsString::from(SERVICE_NAME),
            display_name:     OsString::from(SERVICE_DISPLAY),
            service_type:     ServiceType::OWN_PROCESS,
            start_type:       ServiceStartType::AutoStart,
            error_control:    ServiceErrorControl::Normal,
            executable_path:  exe,
            launch_arguments: vec![],
            dependencies:     vec![],
            account_name:     None,
            account_password: None,
        };

        manager.create_service(&info, ServiceAccess::CHANGE_CONFIG)?;
        info!("ShieldAV service installed");
        Ok(())
    }

    pub fn uninstall_service() -> Result<()> {
        let manager = ServiceManager::local_computer(
            None::<&str>,
            ServiceManagerAccess::CONNECT,
        )?;
        let svc = manager.open_service(SERVICE_NAME, ServiceAccess::DELETE)?;
        svc.delete()?;
        info!("ShieldAV service uninstalled");
        Ok(())
    }

    pub fn run_as_service() -> Result<()> {
        service_dispatcher::start(SERVICE_NAME, ffi_service_main)
            .map_err(Into::into)
    }

    define_windows_service!(ffi_service_main, service_main);

    fn service_main(_args: Vec<OsString>) {
        if let Err(e) = run_service() {
            tracing::error!("service failed: {}", e);
        }
    }

    fn run_service() -> Result<()> {
        let (tx, rx) = std::sync::mpsc::channel();

        let handler = move |ctrl| -> ServiceControlHandlerResult {
            match ctrl {
                ServiceControl::Stop | ServiceControl::Shutdown => {
                    let _ = tx.send(());
                    ServiceControlHandlerResult::NoError
                }
                ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
                _ => ServiceControlHandlerResult::NotImplemented,
            }
        };

        let status_handle = service_control_handler::register(SERVICE_NAME, handler)?;

        status_handle.set_service_status(ServiceStatus {
            service_type:             ServiceType::OWN_PROCESS,
            current_state:            ServiceState::Running,
            controls_accepted:        ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN,
            exit_code:                ServiceExitCode::Win32(0),
            checkpoint:               0,
            wait_hint:                Duration::default(),
            process_id:               None,
        })?;

        let core = crate::core::ServiceCore::new()?;

        std::thread::spawn(move || {
            if let Err(e) = core.run() {
                tracing::error!("service core error: {}", e);
            }
        });

        rx.recv().ok();

        status_handle.set_service_status(ServiceStatus {
            service_type:      ServiceType::OWN_PROCESS,
            current_state:     ServiceState::Stopped,
            controls_accepted: ServiceControlAccept::empty(),
            exit_code:         ServiceExitCode::Win32(0),
            checkpoint:        0,
            wait_hint:         Duration::default(),
            process_id:        None,
        })?;

        Ok(())
    }
}
