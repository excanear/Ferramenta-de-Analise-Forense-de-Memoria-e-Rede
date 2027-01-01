use crate::cases;
use serde::Serialize;
use std::{ffi::OsStr, os::windows::ffi::OsStrExt, os::windows::process::CommandExt, path::Path, path::PathBuf, process::Command};
use tauri::{AppHandle, Manager, Window};
use tauri_plugin_dialog::DialogExt;
use windows_sys::Win32::UI::{
    Shell::{IsUserAnAdmin, ShellExecuteW},
    WindowsAndMessaging::SW_SHOWNORMAL,
};

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SystemInfo {
    elevated: bool,
    host: String,
    user: String,
    version: &'static str,
    documents: PathBuf,
}

pub fn is_elevated() -> bool {
    // SAFETY: a função não recebe argumentos e só consulta o token do processo
    unsafe { IsUserAnAdmin() != 0 }
}

#[tauri::command]
pub fn system_info(app: AppHandle) -> SystemInfo {
    SystemInfo {
        elevated: is_elevated(),
        host: std::env::var("COMPUTERNAME").unwrap_or_default(),
        user: std::env::var("USERNAME").unwrap_or_default(),
        version: env!("CARGO_PKG_VERSION"),
        documents: app.path().document_dir().unwrap_or_else(|_| r"C:\Temp".into()),
    }
}

/// Pede a elevação ao Windows. Se a pessoa recusar, o app continua aberto.
#[tauri::command]
pub async fn relaunch_elevated(app: AppHandle) -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let file = wide(exe.as_os_str());
    let verb = wide(OsStr::new("runas"));
    // SAFETY: as duas cadeias terminam em zero e vivem até o fim da chamada
    let result =
        unsafe { ShellExecuteW(std::ptr::null_mut(), verb.as_ptr(), file.as_ptr(), std::ptr::null(), std::ptr::null(), SW_SHOWNORMAL) };
    if result as isize <= 32 {
        return Err("O Windows não autorizou a abertura como administrador.".into());
    }
    app.exit(0);
    Ok(())
}

fn wide(text: &OsStr) -> Vec<u16> {
    text.encode_wide().chain(Some(0)).collect()
}

#[tauri::command]
pub async fn choose_output(window: Window, suggested: String) -> Option<PathBuf> {
    let mut dialog = window.dialog().file().set_parent(&window).add_filter("Pacote forense", &["fpkg"]);
    let suggested = PathBuf::from(suggested);
    if let Some(folder) = suggested.parent().filter(|p| p.is_dir()) {
        dialog = dialog.set_directory(folder);
    }
    if let Some(name) = suggested.file_name() {
        dialog = dialog.set_file_name(name.to_string_lossy());
    }
    dialog.blocking_save_file()?.into_path().ok()
}

#[tauri::command]
pub async fn choose_certificate(window: Window) -> Option<PathBuf> {
    let dialog = window.dialog().file().set_parent(&window).add_filter("Certificado", &["pfx", "p12"]);
    dialog.blocking_pick_file()?.into_path().ok()
}

/// Mostra no Explorer. Só aceita pacotes da lista de casos recentes.
#[tauri::command]
pub fn reveal_case(app: AppHandle, path: PathBuf) -> Result<(), String> {
    if !cases::load(&app).iter().any(|c| c.path == path) {
        return Err("Este pacote não está nos casos recentes.".into());
    }
    show(&path, true)
}

/// Abre o arquivo no programa padrão, ou a pasta com ele selecionado.
pub fn show(path: &Path, folder: bool) -> Result<(), String> {
    if !path.is_file() {
        return Err("O arquivo não está mais neste caminho.".into());
    }
    // O Explorer exige as aspas só em volta do caminho; um caminho do Windows não contém aspas
    Command::new("explorer.exe")
        .raw_arg(format!("{}\"{}\"", if folder { "/select," } else { "" }, path.display()))
        .spawn()
        .map(|_| ())
        .map_err(|e| e.to_string())
}
