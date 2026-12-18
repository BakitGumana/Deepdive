#![cfg_attr(target_os = "windows", windows_subsystem = "windows")]

use std::process::{Command, Stdio};
use std::thread;
use std::time::Duration;

fn main() {
    // If a server is already running, just open the browser.
    if std::net::TcpStream::connect("127.0.0.1:8787").is_ok() {
        let _ = open_url("http://127.0.0.1:8787");
        return;
    }

    // Resolve deepdive.exe next to this launcher.
    let exe_dir = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|p| p.to_path_buf()))
        .unwrap_or_else(|| std::path::PathBuf::from("."));
    let deepdive = exe_dir.join("deepdive.exe");
    let deepdive = if deepdive.exists() {
        deepdive
    } else {
        std::path::PathBuf::from("deepdive")
    };

    // Spawn detached server.
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x08000000;
        const DETACHED_PROCESS: u32 = 0x00000008;
        let _ = Command::new(&deepdive)
            .args(["web", "--host", "127.0.0.1", "--port", "8787"])
            .creation_flags(CREATE_NO_WINDOW | DETACHED_PROCESS)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn();
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = Command::new(&deepdive)
            .args(["web", "--host", "127.0.0.1", "--port", "8787"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn();
    }

    // Wait for server readiness.
    for _ in 0..40 {
        if std::net::TcpStream::connect("127.0.0.1:8787").is_ok() {
            break;
        }
        thread::sleep(Duration::from_millis(250));
    }

    // Open browser.
    let _ = open_url("http://127.0.0.1:8787");
}

#[cfg(target_os = "windows")]
fn open_url(url: &str) -> std::io::Result<()> {
    Command::new("cmd").args(["/C", "start", "", url]).spawn()?;
    Ok(())
}

#[cfg(target_os = "macos")]
fn open_url(url: &str) -> std::io::Result<()> {
    Command::new("open").arg(url).spawn()?;
    Ok(())
}

#[cfg(target_os = "linux")]
fn open_url(url: &str) -> std::io::Result<()> {
    Command::new("xdg-open").arg(url).spawn()?;
    Ok(())
}
