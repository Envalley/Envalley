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
use app_hub::{Hub, input, router, serve, store::Store};
use tokio::{
    net::TcpListener,
    signal::unix::{SignalKind, signal},
};

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    app_hub::install_panic_handler();
    match run().await {
        Ok(code) => code,
        Err(error) => {
            let _ = report_result(io::stderr(), format!("envalley-hub: {error:#}"));
            ExitCode::FAILURE
        }
    }
}

// A stalled pipe reader must not hold up the HTTP runtime or keep the CLI alive.
fn write_in_background(
    mut output: impl Write + Send + 'static,
    line: String,
) -> io::Result<mpsc::Receiver<io::Result<()>>> {
    let (sent, done) = mpsc::channel();
    thread::Builder::new().spawn(move || {
        let result = writeln!(output, "{line}").and_then(|_| output.flush());
        let _ = sent.send(result);
    })?;
    Ok(done)
}

fn report_result(output: impl Write + Send + 'static, line: String) -> Result<()> {
    write_in_background(output, line)?.recv_timeout(Duration::from_millis(250))??;
    Ok(())
}

async fn run() -> Result<ExitCode> {
    let args: Vec<_> = env::args_os().skip(1).collect();
    let usage = "Usage: envalley-hub <init|serve|register-site> DIR, inspect DIR [--site] or reset-password DIR LOGIN";
    let action = args.first().and_then(|v| v.to_str()).context(usage)?;
    let dir = Path::new(args.get(1).filter(|s| !s.is_empty()).context(usage)?);
    let path = dir.display();
    match (action, args.len()) {
        ("init", 2) => {
            let (login, password) = input::init().await?;
            Store::init(dir, &login, &password)?;
            let _ = report_result(
                io::stdout(),
                format!("Initialized {path}. Run envalley-hub serve DIR to start the Hub."),
            );
        }
        ("register-site", 2) => {
            let body = input::site()?;
            let result = Store::register_site(dir, &body).await?;
            report_result(io::stdout(), result).context(
                "Cannot confirm registration output. Check inspect DIR --site before retrying",
            )?;
        }
        ("inspect", 3) if args[2] == "--site" => {
            let (ok, text) = Store::inspect_site(dir, &input::site()?)?;
            report_result(io::stdout(), text).context("Cannot confirm site inspection output")?;
            if !ok {
                return Ok(ExitCode::from(2));
            }
        }
        ("inspect", 2) => {
            let (ok, text) = Store::inspect(dir).context("Cannot inspect the installation")?;
            report_result(io::stdout(), text)
                .context("Cannot write the complete inspection report")?;
            if !ok {
                return Ok(ExitCode::from(2));
            }
        }
        ("reset-password", 3) => {
            let login = args[2].to_str().filter(|v| !v.is_empty()).context(usage)?;
            let password = input::reset().await?;
            Store::reset_password(dir, login, &password).context(
                "Cannot reset password. Preserve the installation directory and run inspect before retrying",
            )?;
            let _ = report_result(
                io::stdout(),
                "Password reset. Review access with inspect before starting the Hub.".into(),
            );
        }
        ("serve", 2) => {
            let addr = listen_address()?;
            let store = Store::open(dir).with_context(|| {
                format!("Cannot open store at {path}. Check the directory and permissions, then run inspect")
            })?;
            start(addr, store).await?;
        }
        _ => bail!(usage),
    }
    Ok(ExitCode::SUCCESS)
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

async fn start(addr: SocketAddr, store: Store) -> Result<()> {
    let mut interrupt = signal(SignalKind::interrupt())?;
    let mut terminate = signal(SignalKind::terminate())?;
    let configured = match env::var("ENVALLEY_PUBLIC_ORIGIN") {
        Ok(value) => Some(value),
        Err(VarError::NotPresent)
            if addr.ip() == Ipv4Addr::LOCALHOST || addr.ip() == std::net::Ipv6Addr::LOCALHOST =>
        {
            None
        }
        _ => bail!("Set ENVALLEY_PUBLIC_ORIGIN for the public address"),
    };
    let listener = TcpListener::bind(addr)
        .await
        .with_context(|| format!("Cannot bind {addr}. Check HOST and PORT"))?;
    let address = listener.local_addr()?;
    let origin = configured.unwrap_or_else(|| match address.port() {
        80 => "http://localhost".into(),
        port => format!("http://localhost:{port}"),
    });
    let hub = Hub::start(store, &origin)?;
    let routes = router(&hub);
    serve(
        listener,
        routes,
        hub,
        async move {
            tokio::select! {
                _ = interrupt.recv() => {},
                _ = terminate.recv() => {},
            }
        },
        move || {
            write_in_background(
                io::stdout(),
                format!("Listening on http://{address}\nOpen {origin}/"),
            )
            .context("Cannot start listener notification")
            .map(|_| ())
        },
    )
    .await
}
