#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod analysis;
mod cases;
mod collector;
mod system;

use analysis::OpenCase;
use collector::Running;
use tauri::{Manager, RunEvent, WebviewUrl, WebviewWindowBuilder, WindowEvent};
use tauri_plugin_dialog::{DialogExt, MessageDialogButtons, MessageDialogKind};

fn main() {
    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .manage(Running::default())
        .manage(OpenCase::default())
        .invoke_handler(tauri::generate_handler![
            system::system_info,
            system::relaunch_elevated,
            system::choose_output,
            system::choose_certificate,
            system::reveal_case,
            collector::start_collection,
            collector::cancel_collection,
            analysis::choose_package,
            analysis::analyze_package,
            analysis::close_case,
            analysis::choose_report,
            analysis::export_report,
            analysis::show_report,
            cases::recent_cases,
            cases::forget_case,
        ])
        .on_window_event(|window, event| {
            let WindowEvent::CloseRequested { api, .. } = event else { return };
            if !window.state::<Running>().is_busy() {
                return;
            }
            api.prevent_close();
            let app = window.app_handle().clone();
            window
                .dialog()
                .message("Há uma coleta em andamento. Se fechar agora, nenhum pacote será gravado.")
                .title("DFIR Forensics Toolkit")
                .kind(MessageDialogKind::Warning)
                .buttons(MessageDialogButtons::OkCancelCustom("Fechar mesmo assim".into(), "Continuar a coleta".into()))
                .parent(window)
                .show(move |close| {
                    if close {
                        app.exit(0);
                    }
                });
        })
        .setup(|app| {
            // O WebView2 não divide a pasta de dados entre um processo comum e um elevado
            let profile = if system::is_elevated() { "webview-admin" } else { "webview" };
            WebviewWindowBuilder::new(app, "main", WebviewUrl::default())
                .title("DFIR Forensics Toolkit")
                .inner_size(1280.0, 820.0)
                .min_inner_size(760.0, 560.0)
                .center()
                .decorations(false)
                .shadow(true)
                .data_directory(app.path().app_local_data_dir()?.join(profile))
                .build()?;
            Ok(())
        })
        .build(tauri::generate_context!())
        .expect("falha ao iniciar o aplicativo")
        .run(|app, event| {
            if let RunEvent::Exit = event {
                app.state::<Running>().cancel(); // Nenhum coletor fica para trás
            }
        });
}
