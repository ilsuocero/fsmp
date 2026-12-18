#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::path::PathBuf;
use tauri::{WebviewUrl, WebviewWindowBuilder};
use tracing::Level;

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

fn main() {
    let _ = tracing_subscriber::fmt()
        .with_max_level(Level::INFO)
        .try_init();

    let data_dir = default_desktop_data_dir();
    let _ = std::fs::create_dir_all(&data_dir);

    std::env::set_var("FSMP_DATA_DIR", &data_dir);
    std::env::set_var("FSMP_ALLOW_EMPTY_BOOTSTRAP", "1");
    std::env::set_var("FSMP_DESKTOP_APP", "1");
    if std::env::var("FSMP_RELAYS").unwrap_or_default().trim().is_empty()
        && std::env::var("FSMP_RELAY_URL")
            .unwrap_or_default()
            .trim()
            .is_empty()
    {
        std::env::set_var(
            "FSMP_RELAYS",
            "https://fsmp.narrasite.com,https://fsmp.costadelgrillo.com",
        );
    }

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("Failed creating Tokio runtime");

    // Keep runtime alive in a background thread so axum/IMAP/SMTP tasks continue running cleanly.
    let (tx, rx) = std::sync::mpsc::channel::<Result<(String, String), String>>();
    std::thread::spawn(move || {
        rt.block_on(async move {
            match fsmpd::start_daemon_services().await {
                Ok((registry, local_addr)) => {
                    let url = format!("http://{local_addr}/");
                    let tok = registry.admin_token.clone();
                    let _ = tx.send(Ok((url, tok)));
                    std::future::pending::<()>().await;
                }
                Err(e) => {
                    let _ = tx.send(Err(e.to_string()));
                }
            }
        });
    });

    let (http_url, admin_token) = rx
        .recv()
        .expect("Daemon startup channel closed")
        .expect("Failed starting FSMP Mail engine");

    let init_script = format!(
        "window.__FSMP_DESKTOP_TOKEN__ = {}; window.__FSMP_APP_SHELL__ = 'tauri-desktop';",
        serde_json::to_string(&admin_token).unwrap_or_else(|_| "\"\"".to_string())
    );

    let parsed_url: tauri::Url = http_url.parse().expect("Invalid local FSMP URL");
    let allowed_url = parsed_url.clone();

    tauri::Builder::default()
        .setup(move |app| {
            let nav_base = allowed_url.clone();
            WebviewWindowBuilder::new(app, "main", WebviewUrl::External(parsed_url.clone()))
                .title("FSMP Mail")
                .inner_size(1180.0, 820.0)
                .min_inner_size(380.0, 600.0)
                .initialization_script(&init_script)
                .on_navigation(move |nav_url| is_allowed_webview_navigation(nav_url, &nav_base))
                .build()?;
            Ok(())
        })
        .run(tauri::generate_context!())
        .expect("Failed running FSMP Mail Desktop");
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
