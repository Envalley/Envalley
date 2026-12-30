mod store;

use std::{
    env::{self, VarError},
    io::{self, Write},
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::Path,
    process::ExitCode,
    sync::mpsc,
    thread,
    time::Duration,
};

use anyhow::{Context, Result, bail};
use app_hub::{Status, router};
use axum::Router;
use store::Store;
use tokio::{
    net::TcpListener,
    signal::unix::{SignalKind, signal},
};

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    match run().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            report_result(io::stderr(), format!("envalley-hub: {error:#}"));
            ExitCode::FAILURE
        }
    }
}

// A stalled pipe reader must not hold up the HTTP runtime or keep the CLI alive.
fn write_in_background(
    mut output: impl Write + Send + 'static,
    line: String,
) -> io::Result<mpsc::Receiver<()>> {
    let (sent, done) = mpsc::channel();
    thread::Builder::new().spawn(move || {
        let _ = writeln!(output, "{line}");
        let _ = sent.send(());
    })?;
    Ok(done)
}

fn report_result(output: impl Write + Send + 'static, line: String) {
    if let Ok(done) = write_in_background(output, line) {
        let _ = done.recv_timeout(Duration::from_millis(250));
    }
}

async fn run() -> Result<()> {
    let mut args = env::args_os().skip(1);
    let usage = "Usage: envalley-hub <init|serve> DIR";
    let action = args.next().context(usage)?;
    let dir = args.next().filter(|s| !s.is_empty()).context(usage)?;
    if args.next().is_some() {
        bail!(usage);
    }
    let dir = Path::new(&dir);
    match action.to_str() {
        Some("init") => {
            Store::init(dir).with_context(|| format!("Cannot initialize {}", dir.display()))?;
            report_result(io::stdout(), format!("Initialized {}", dir.display()));
            Ok(())
        }
        Some("serve") => {
            let addr = listen_address()?;
            let (store, status) = Store::open(dir).with_context(|| {
                format!(
                    "Cannot open store at {}. Check the directory and permissions",
                    dir.display()
                )
            })?;
            serve(addr, router(status), store).await
        }
        _ => bail!(usage),
    }
}

fn listen_address() -> Result<SocketAddr> {
    let host = match env::var("HOST") {
        Err(VarError::NotPresent) => IpAddr::V4(Ipv4Addr::LOCALHOST),
        value => value
            .ok()
            .and_then(|v| v.parse().ok())
            .context("Set HOST to an IP address")?,
    };
    let port = match env::var("PORT") {
        Err(VarError::NotPresent) => 8080,
        value => value
            .ok()
            .filter(|v| v.bytes().all(|b| b.is_ascii_digit()))
            .and_then(|v| v.parse().ok())
            .context("Set PORT to a decimal number in 0..65535")?,
    };
    Ok(SocketAddr::new(host, port))
}

async fn serve(addr: SocketAddr, routes: Router, store: Store) -> Result<()> {
    let mut interrupt = signal(SignalKind::interrupt())?;
    let mut terminate = signal(SignalKind::terminate())?;
    let listener = TcpListener::bind(addr)
        .await
        .with_context(|| format!("Cannot bind {addr}. Check HOST and PORT"))?;
    let address = listener.local_addr()?;
    write_in_background(io::stdout(), format!("Listening on http://{address}"))
        .context("Cannot start listener notification")?;
    axum::serve(listener, routes)
        .with_graceful_shutdown(async move {
            tokio::select! {
                _ = interrupt.recv() => {},
                _ = terminate.recv() => {},
            }
            #[cfg(test)]
            println!("Shutting down");
        })
        .await?;
    store.close()
}

#[cfg(test)]
#[path = "../tests/support/mod.rs"]
mod support;
