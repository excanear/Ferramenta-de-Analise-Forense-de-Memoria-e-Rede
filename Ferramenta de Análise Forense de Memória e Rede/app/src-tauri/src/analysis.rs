use crate::{
    cases::{self, RecentCase},
    collector::CREATE_NO_WINDOW,
};
use serde::Deserialize;
use std::{
    fs,
    os::windows::process::CommandExt,
    path::{Path, PathBuf},
    process::{Command, Stdio},
};
use tauri::{ipc::Response, AppHandle, Manager, Window};
use tauri_plugin_dialog::DialogExt;

/// Só o que a lista de recentes guarda. O resto do JSON segue direto para a tela.
#[derive(Deserialize)]
struct Summary {
    risk: String,
    package: PackageSummary,
    evidence: EvidenceSummary,
}

#[derive(Deserialize)]
struct PackageSummary {
    protection: String,
    signature: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct EvidenceSummary {
    timestamp_utc: Option<String>,
    system_info: SystemSummary,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct SystemSummary {
    hostname: Option<String>,
}

#[derive(Deserialize)]
struct Failure {
    error: String,
}

#[tauri::command]
pub async fn choose_package(window: Window) -> Option<PathBuf> {
    let dialog = window.dialog().file().set_parent(&window).add_filter("Pacote forense", &["fpkg"]);
    dialog.blocking_pick_file()?.into_path().ok()
}

/// A evidência decifrada vai da memória do analisador para a da tela, sem passar pelo disco.
#[tauri::command]
pub async fn analyze_package(app: AppHandle, path: PathBuf, password: String, network: bool) -> Result<Response, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let json = run(&app, &path, &password, network)?;
        let summary = serde_json::from_slice(&json).map_err(|e| format!("Resposta inesperada do analisador: {e}"))?;
        let size = fs::metadata(&path).map(|m| m.len()).unwrap_or_default();
        let known = cases::load(&app).into_iter().find(|c| c.path == path);
        if let Err(e) = cases::remember(&app, recent(path, size, known, summary)) {
            eprintln!("Casos recentes não atualizados: {e}");
        }
        Ok(Response::new(json))
    })
    .await
    .map_err(|e| e.to_string())?
}

fn run(app: &AppHandle, path: &Path, password: &str, network: bool) -> Result<Vec<u8>, String> {
    if !path.is_absolute() {
        return Err("Informe o caminho completo do pacote.".into());
    }
    let resources = app.path().resource_dir().map_err(|e| e.to_string())?;
    let java = plain(&resources).join("runtime").join("bin").join("java.exe");
    let mut command = Command::new(&java);
    command.args(["-XX:+UseSerialGC", "-Djava.awt.headless=true", "-jar"]).arg(plain(&resources).join("analyzer.jar"));
    command.arg("--json").arg(path).arg("-");
    if !network {
        command.arg("--no-network");
    }
    // Opções de Java deixadas no ambiente carregariam código de fora neste processo
    for variable in ["JAVA_TOOL_OPTIONS", "_JAVA_OPTIONS", "JDK_JAVA_OPTIONS"] {
        command.env_remove(variable);
    }
    let output = command
        .env("FPKG_PASSWORD", password)
        .creation_flags(CREATE_NO_WINDOW)
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("Não foi possível iniciar o analisador ({}): {e}", java.display()))?;
    if output.status.success() {
        return Ok(output.stdout);
    }
    Err(failure(&output.stdout, &output.stderr))
}

/// O Java não aceita o prefixo \\?\ que o Tauri põe na pasta de recursos.
fn plain(path: &Path) -> PathBuf {
    path.to_str().and_then(|p| p.strip_prefix(r"\\?\")).filter(|p| !p.starts_with("UNC")).map_or_else(|| path.to_path_buf(), PathBuf::from)
}

fn failure(stdout: &[u8], stderr: &[u8]) -> String {
    if let Ok(Failure { error }) = serde_json::from_slice(stdout) {
        let mut letters = error.chars();
        return letters.next().map(|first| first.to_uppercase().chain(letters).collect()).unwrap_or(error);
    }
    match String::from_utf8_lossy(stderr).trim() {
        "" => "O analisador parou antes de terminar.".into(),
        text => text.into(),
    }
}

fn recent(path: PathBuf, size: u64, known: Option<RecentCase>, summary: Summary) -> RecentCase {
    let file = path.file_stem().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    let host = summary.evidence.system_info.hostname.filter(|h| !h.trim().is_empty());
    RecentCase {
        name: known.map(|c| c.name).or(host).unwrap_or(file),
        path,
        collected_at: summary.evidence.timestamp_utc.unwrap_or_default(),
        size,
        protection: match summary.package.protection.as_str() {
            "ENCRYPTED" => "Encrypted",
            "HMAC" => "Hmac",
            _ => "None",
        }
        .into(),
        signed: summary.package.signature == "VALID",
        risk: Some(summary.risk),
        missing: false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn summary() -> Summary {
        serde_json::from_str(
            r#"{"risk":"ALTO","package":{"version":2,"protection":"HMAC","signature":"INVALID"},"findings":[],
                "evidence":{"TimestampUtc":"2026-12-31T15:00:00Z","SystemInfo":{"Hostname":"PC-9"},"Processes":[]}}"#,
        )
        .unwrap()
    }

    #[test]
    fn keeps_the_name_given_by_the_person() {
        let first = recent(r"C:\a.fpkg".into(), 5, None, summary());
        assert_eq!((first.name.as_str(), first.protection.as_str(), first.signed), ("PC-9", "Hmac", false));
        assert_eq!(first.risk.as_deref(), Some("ALTO"));
        let known = RecentCase { name: "Financeiro".into(), ..first };
        assert_eq!(recent(r"C:\a.fpkg".into(), 5, Some(known), summary()).name, "Financeiro");
    }

    #[test]
    fn failure_messages() {
        assert_eq!(failure(br#"{"error":"senha incorreta"}"#, b""), "Senha incorreta");
        assert_eq!(failure(b"", b" x "), "x");
        assert!(failure(b"{", b"").contains("parou"));
    }

    #[test]
    fn removes_the_prefix_java_rejects() {
        assert_eq!(plain(Path::new(r"\\?\C:\App")), PathBuf::from(r"C:\App"));
        assert_eq!(plain(Path::new(r"C:\App")), PathBuf::from(r"C:\App"));
    }
}
