//! Local credentials are read before taking ownership of a directory.

use std::{
    fs::File,
    io::{self, BufRead, IsTerminal, Read, Write},
};

use anyhow::{Context, Result, bail, ensure};
use rustix::{
    fs::{Mode, OFlags, open},
    termios::{InputModes, LocalModes, OptionalActions, Termios, tcgetattr, tcsetattr},
};
use tokio::signal::unix::{SignalKind, signal};
use unicode_normalization::UnicodeNormalization;

// Leave room for decomposed Unicode before normalization. Reject a full Linux
// canonical line rather than accepting a prefix truncated by the terminal.
const LIMIT: usize = 4096;
const RESET: &str = "Reset revokes this user's personal tokens and SSH registrations, and cancels \
                     unused invitations they issued. Independent automations keep working.\n";

pub fn site() -> Result<Vec<u8>> {
    ensure!(
        !io::stdin().is_terminal(),
        "Supply one JSON object over private standard input"
    );
    let mut bytes = Vec::new();
    io::stdin().take(16 * 1024 + 1).read_to_end(&mut bytes)?;
    Ok(bytes)
}

pub async fn init() -> Result<(String, String)> {
    read_credentials(true).await
}

pub async fn reset() -> Result<String> {
    Ok(read_credentials(false).await?.1)
}

async fn read_credentials(initializing: bool) -> Result<(String, String)> {
    let (login, password, confirmation) = if io::stdin().is_terminal() {
        hidden(&terminal()?, initializing).await?
    } else {
        let mut input = io::stdin().lock();
        let login = if initializing {
            line(&mut input)?
        } else {
            String::new()
        };
        (login, line(&mut input)?, line(&mut input)?)
    };
    ensure!(
        password.nfc().eq(confirmation.nfc()),
        "Passwords do not match"
    );
    Ok((login, password))
}

fn line(input: &mut impl BufRead) -> Result<String> {
    let mut value = String::new();
    input.take(LIMIT as u64).read_line(&mut value)?;
    complete(&value)
}

fn complete(value: &str) -> Result<String> {
    ensure!(value.len() < LIMIT, "Input line too long");
    let value = value.strip_suffix('\n').context("Incomplete input line")?;
    Ok(value.strip_suffix('\r').unwrap_or(value).to_owned())
}

fn terminal() -> Result<File> {
    // Reopen the terminal so nonblocking mode doesn't affect the caller's fd.
    let fd = open(
        "/proc/self/fd/0",
        OFlags::RDWR | OFlags::CLOEXEC | OFlags::NONBLOCK | OFlags::NOCTTY,
        Mode::empty(),
    )
    .context("Cannot open terminal. Supply credentials over private stdin")?;
    Ok(File::from(fd))
}

async fn prompt(mut tty: &File, label: &str) -> Result<String> {
    tty.write_all(label.as_bytes())?;
    // In canonical mode the kernel does the line editing and delivers one line per read.
    let mut bytes = [0; LIMIT];
    // Keep signal handling live even when the terminal supplies no input.
    let len = loop {
        match tty.read(&mut bytes) {
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                tokio::time::sleep(std::time::Duration::from_millis(20)).await
            }
            result => break result?,
        }
    };
    complete(std::str::from_utf8(&bytes[..len]).context("Expected UTF-8 input")?)
}

async fn hidden(mut tty: &File, initializing: bool) -> Result<(String, String, String)> {
    let mut interrupt = signal(SignalKind::interrupt())?;
    let mut terminate = signal(SignalKind::terminate())?;
    let mut hangup = signal(SignalKind::hangup())?;
    let mut quit = signal(SignalKind::quit())?;

    let original = tcgetattr(tty)?;
    let mut hidden = original.clone();
    hidden
        .input_modes
        .remove(InputModes::ISTRIP | InputModes::IUCLC | InputModes::INLCR | InputModes::IGNCR);
    hidden
        .input_modes
        .insert(InputModes::ICRNL | InputModes::IUTF8);
    hidden
        .local_modes
        .remove(LocalModes::ECHO | LocalModes::ECHONL);
    hidden
        .local_modes
        .insert(LocalModes::ICANON | LocalModes::ISIG);
    tcsetattr(tty, OptionalActions::Now, &hidden)?;
    let _restore = Restore(tty, original);
    ensure!(
        !tcgetattr(tty)?.local_modes.contains(LocalModes::ECHO),
        "Cannot hide input"
    );
    // A single paste can include every field. Hide input before the first prompt.
    if !initializing {
        tty.write_all(RESET.as_bytes())?;
    }
    tokio::select! {
        biased;
        _ = interrupt.recv() => {},
        _ = terminate.recv() => {},
        _ = hangup.recv() => {},
        _ = quit.recv() => {},
        pair = async {
            let login = if initializing {
                let login = prompt(tty, "Administrator login (hidden): ").await?;
                tty.write_all(b"\n")?;
                login
            } else {
                String::new()
            };
            let password = prompt(tty, "New password: ").await?;
            let confirmation = prompt(tty, "\nConfirm password: ").await?;
            Ok((login, password, confirmation))
        } => return pair,
    }
    bail!("Input interrupted")
}

struct Restore<'a>(&'a File, Termios);

impl Drop for Restore<'_> {
    fn drop(&mut self) {
        // Discard input queued by the terminal driver before restoring echo.
        let _ = rustix::termios::tcflush(self.0, rustix::termios::QueueSelector::IFlush);
        let _ = tcsetattr(self.0, OptionalActions::Flush, &self.1);
        let _ = self.0.write_all(b"\n");
    }
}
