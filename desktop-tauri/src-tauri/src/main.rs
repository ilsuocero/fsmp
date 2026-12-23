#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::io::Read;
use std::net::TcpStream;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tauri::{RunEvent, Theme, WebviewUrl, WebviewWindowBuilder};

fn default_desktop_data_dir() -> PathBuf {
    if let Ok(explicit) = std::env::var("FSMP_DATA_DIR") {
        let trimmed = explicit.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }
    #[cfg(target_os = "windows")]
    {
        if let Some(appdata) = std::env::var_os("APPDATA") {
            return PathBuf::from(appdata).join("org.fsmp.mail");
        }
    }
    #[cfg(target_os = "macos")]
    {
        if let Some(home) = std::env::var_os("HOME") {
            return PathBuf::from(home)
                .join("Library")
                .join("Application Support")
                .join("org.fsmp.mail");
        }
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    {
        if let Some(xdg) = std::env::var_os("XDG_DATA_HOME") {
            if !xdg.is_empty() {
                return PathBuf::from(xdg).join("org.fsmp.mail");
            }
        }
        if let Some(home) = std::env::var_os("HOME") {
            return PathBuf::from(home)
                .join(".local")
                .join("share")
                .join("org.fsmp.mail");
        }
    }
    PathBuf::from("./fsmp-mail-data")
}

fn generate_local_token() -> String {
    let mut buf = [0u8; 32];
    if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
        let _ = f.read_exact(&mut buf);
    } else {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(1);
        buf[..16].copy_from_slice(&nanos.to_le_bytes());
    }
    buf.iter().map(|b| format!("{b:02x}")).collect()
}

fn resolve_bridge_binary() -> PathBuf {
    if let Ok(p) = std::env::var("FSMP_BRIDGE_BIN") {
        let pb = PathBuf::from(p);
        if pb.exists() {
            return pb;
        }
    }
    let candidates = [
        PathBuf::from("/usr/lib/fsmp-mail/fsmp-bridge"),
        PathBuf::from("/usr/bin/fsmp-bridge"),
    ];
    for c in candidates {
        if c.exists() {
            return c;
        }
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let name = if cfg!(target_os = "windows") {
                "fsmp-bridge.exe"
            } else {
                "fsmp-bridge"
            };
            let sibling = dir.join(name);
            if sibling.exists() {
                return sibling;
            }
        }
    }
    PathBuf::from("fsmp-bridge")
}

fn wait_for_health(addr: &str, timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if TcpStream::connect(addr).is_ok() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(150));
    }
    false
}

fn main() {
    let data_dir = default_desktop_data_dir();
    let _ = std::fs::create_dir_all(&data_dir);

    let admin_token = std::env::var("FSMP_ADMIN_TOKEN")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(generate_local_token);

    let bridge_bin = resolve_bridge_binary();
    let mut cmd = Command::new(&bridge_bin);
    cmd.args([
        "app",
        "--data-dir",
        &data_dir.to_string_lossy(),
        "--http-addr",
        "127.0.0.1:7780",
        "--imap-addr",
        "127.0.0.1:1143",
        "--smtp-addr",
        "127.0.0.1:1025",
        "--shell",
        "tauri-desktop",
    ])
    .env("FSMP_ADMIN_TOKEN", &admin_token)
    .env("FSMP_APP_SHELL", "tauri-desktop")
    .stdin(Stdio::null())
    .stdout(Stdio::null())
    .stderr(Stdio::null());

    if std::env::var("FSMP_STRICT_DNSSEC").as_deref() == Ok("1") {
        cmd.arg("--strict-dnssec");
    }

    let child = cmd
        .spawn()
        .unwrap_or_else(|e| panic!("Failed starting {}: {e}", bridge_bin.display()));
    let child_arc: Arc<Mutex<Option<Child>>> = Arc::new(Mutex::new(Some(child)));

    let _ = wait_for_health("127.0.0.1:7780", Duration::from_secs(10));

    let http_url = "http://127.0.0.1:7780/";
    let init_script = format!(
        "window.__FSMP_DESKTOP_TOKEN__ = {}; window.__FSMP_APP_SHELL__ = 'tauri-desktop';",
        serde_json::to_string(&admin_token).unwrap_or_else(|_| "\"\"".to_string())
    );

    let parsed_url: tauri::Url = http_url.parse().expect("Invalid local FSMP URL");
    let allowed_url = parsed_url.clone();

    let app = tauri::Builder::default()
        .setup(move |app| {
            let nav_base = allowed_url.clone();
            WebviewWindowBuilder::new(app, "main", WebviewUrl::External(parsed_url.clone()))
                .title("FSMP Mail 0.11.1")
                .theme(Some(Theme::Dark))
                .inner_size(1200.0, 820.0)
                .min_inner_size(380.0, 600.0)
                .initialization_script(&init_script)
                .on_navigation(move |nav_url| is_allowed_webview_navigation(nav_url, &nav_base))
                .build()?;
            Ok(())
        })
        .build(tauri::generate_context!())
        .expect("Failed building FSMP Mail Desktop");

    let exit_child = Arc::clone(&child_arc);
    app.run(move |_app_handle, event| {
        if let RunEvent::Exit = event {
            if let Ok(mut guard) = exit_child.lock() {
                if let Some(mut c) = guard.take() {
                    let _ = c.kill();
                    let _ = c.wait();
                }
            }
        }
    });
}

fn is_allowed_webview_navigation(nav_url: &tauri::Url, allowed_url: &tauri::Url) -> bool {
    nav_url.as_str() == "about:blank"
        || (nav_url.scheme() == allowed_url.scheme()
            && nav_url.host_str() == allowed_url.host_str()
            && nav_url.port_or_known_default() == allowed_url.port_or_known_default())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn desktop_webview_blocks_external_navigation() {
        let local: tauri::Url = "http://127.0.0.1:7780/".parse().unwrap();
        assert!(is_allowed_webview_navigation(
            &"http://127.0.0.1:7780/index.html".parse().unwrap(),
            &local
        ));
        assert!(is_allowed_webview_navigation(
            &"about:blank".parse().unwrap(),
            &local
        ));
        assert!(!is_allowed_webview_navigation(
            &"https://evil.example/phish".parse().unwrap(),
            &local
        ));
        assert!(!is_allowed_webview_navigation(
            &"http://127.0.0.1:9999/".parse().unwrap(),
            &local
        ));
    }
}
