use crate::{
    cases::{self, RecentCase},
    collector::CREATE_NO_WINDOW,
    system,
};
use serde::{Deserialize, Serialize};
use std::{
    fs,
    io::Write,
    os::windows::process::CommandExt,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::Mutex,
};
use tauri::{ipc::Response, AppHandle, Manager, State, Window};
use tauri_plugin_dialog::DialogExt;

/// O caso aberto, só na memória. O laudo sai daqui, sem pedir a senha de novo.
#[derive(Default)]
pub struct OpenCase(Mutex<Option<Case>>);

struct Case {
    json: Vec<u8>,
    exported: Vec<PathBuf>,
}

#[derive(Serialize, Deserialize)]
pub struct ReportFile {
    path: PathBuf,
    size: u64,
    sha256: String,
}

/// Ou os arquivos gravados, ou os que já existiam; nesse caso, nada foi gravado.
#[derive(Serialize, Deserialize, Default)]
#[serde(default)]
pub struct Report {
    files: Vec<ReportFile>,
    existing: Vec<PathBuf>,
}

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
        *app.state::<OpenCase>().0.lock().unwrap() = Some(Case { json: json.clone(), exported: Vec::new() });
        Ok(Response::new(json))
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
pub fn close_case(open: State<OpenCase>) {
    *open.0.lock().unwrap() = None;
}

/// Grava base.pdf, base.json e base.csv, conforme o pedido.
#[tauri::command]
pub async fn export_report(app: AppHandle, base: PathBuf, formats: Vec<String>, overwrite: bool) -> Result<Report, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let targets = targets(&base, &formats)?;
        let existing: Vec<PathBuf> = targets.iter().map(|(_, path)| path.clone()).filter(|p| p.exists()).collect();
        if !existing.is_empty() && !overwrite {
            return Ok(Report { existing, ..Default::default() });
        }
        let json = app.state::<OpenCase>().0.lock().unwrap().as_ref().map(|c| c.json.clone()).ok_or("Nenhum caso aberto.")?;
        let mut command = java(&app)?;
        command.arg("--export");
        for (option, path) in &targets {
            command.arg(option).arg(path);
        }
        let output = finish(command.stdin(Stdio::piped()), &json)?;
        let report: Report = serde_json::from_slice(&output).map_err(|e| format!("Resposta inesperada do analisador: {e}"))?;
        if let Some(case) = app.state::<OpenCase>().0.lock().unwrap().as_mut() {
            case.exported.extend(report.files.iter().map(|f| f.path.clone()));
        }
        Ok(report)
    })
    .await
    .map_err(|e| e.to_string())?
}

fn targets(base: &Path, formats: &[String]) -> Result<Vec<(&'static str, PathBuf)>, String> {
    let name = base.file_name().filter(|_| base.is_absolute()).ok_or("Informe o caminho completo dos arquivos.")?;
    let known = [("pdf", "--pdf"), ("json", "--ioc-json"), ("csv", "--ioc-csv")];
    let chosen = known.iter().filter(|(format, _)| formats.iter().any(|f| f == format)).map(|(format, option)| {
        let mut file = name.to_os_string();
        file.push(format!(".{format}"));
        (*option, base.with_file_name(file))
    });
    Some(chosen.collect::<Vec<_>>()).filter(|t| !t.is_empty()).ok_or("Escolha ao menos um formato.".into())
}

/// Abre o arquivo ou a pasta dele. Só aceita o que este caso exportou.
#[tauri::command]
pub fn show_report(open: State<OpenCase>, path: PathBuf, folder: bool) -> Result<(), String> {
    if !open.0.lock().unwrap().as_ref().is_some_and(|c| c.exported.contains(&path)) {
        return Err("Este arquivo não saiu do caso aberto.".into());
    }
    system::show(&path, folder)
}

#[tauri::command]
pub async fn choose_report(window: Window, suggested: PathBuf) -> Option<PathBuf> {
    let mut dialog = window.dialog().file().set_parent(&window);
    if let Some(folder) = suggested.parent().filter(|p| p.is_dir()) {
        dialog = dialog.set_directory(folder);
    }
    if let Some(name) = suggested.file_name() {
        dialog = dialog.set_file_name(name.to_string_lossy());
    }
    dialog.blocking_save_file()?.into_path().ok()
}

fn run(app: &AppHandle, path: &Path, password: &str, network: bool) -> Result<Vec<u8>, String> {
    if !path.is_absolute() {
        return Err("Informe o caminho completo do pacote.".into());
    }
    let mut command = java(app)?;
    command.arg("--json").arg(path).arg("-");
    if !network {
        command.arg("--no-network");
    }
    finish(command.env("FPKG_PASSWORD", password).stdin(Stdio::null()), &[])
}

fn java(app: &AppHandle) -> Result<Command, String> {
    let resources = app.path().resource_dir().map_err(|e| e.to_string())?;
    let java = plain(&resources).join("runtime").join("bin").join("java.exe");
    let mut command = Command::new(&java);
    command.args(["-XX:+UseSerialGC", "-Djava.awt.headless=true", "-jar"]).arg(plain(&resources).join("analyzer.jar"));
    // Opções de Java deixadas no ambiente carregariam código de fora neste processo
    for variable in ["JAVA_TOOL_OPTIONS", "_JAVA_OPTIONS", "JDK_JAVA_OPTIONS"] {
        command.env_remove(variable);
    }
    command.creation_flags(CREATE_NO_WINDOW).stdout(Stdio::piped()).stderr(Stdio::piped());
    Ok(command)
}

/// O analisador lê a entrada inteira antes de responder, então escrever tudo primeiro não trava.
fn finish(command: &mut Command, input: &[u8]) -> Result<Vec<u8>, String> {
    let mut child = command.spawn().map_err(|e| format!("Não foi possível iniciar o analisador: {e}"))?;
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(input); // Se ele já parou, o motivo está na saída
    }
    let output = child.wait_with_output().map_err(|e| e.to_string())?;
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
    fn report_paths() {
        let formats = ["csv".to_string(), "pdf".into(), "exe".into()];
        let expected = vec![("--pdf", PathBuf::from(r"C:\x\caso.v1.pdf")), ("--ioc-csv", PathBuf::from(r"C:\x\caso.v1.csv"))];
        assert_eq!(targets(Path::new(r"C:\x\caso.v1"), &formats).unwrap(), expected);
        assert!(targets(Path::new("caso"), &formats).is_err());
        assert!(targets(Path::new(r"C:\x\caso"), &[]).is_err());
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
