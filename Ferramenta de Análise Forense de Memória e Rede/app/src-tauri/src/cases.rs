use serde::{Deserialize, Serialize};
use std::{fs, path::PathBuf};
use tauri::{AppHandle, Manager};

const LIMIT: usize = 20;

/// O que fica guardado de um caso. Nunca a senha nem o conteúdo das evidências.
#[derive(Clone, Serialize, Deserialize, Debug, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct RecentCase {
    pub name: String,
    pub path: PathBuf,
    pub collected_at: String,
    pub size: u64,
    pub protection: String,
    pub signed: bool,
    /// Nível da última análise, como no laudo. Ausente se o pacote ainda não foi analisado.
    #[serde(default)]
    pub risk: Option<String>,
    #[serde(default, skip_deserializing)]
    pub missing: bool,
}

fn file(app: &AppHandle) -> Option<PathBuf> {
    app.path().app_config_dir().ok().map(|d| d.join("casos-recentes.json"))
}

pub fn load(app: &AppHandle) -> Vec<RecentCase> {
    file(app).and_then(|f| fs::read(f).ok()).and_then(|bytes| serde_json::from_slice(&bytes).ok()).unwrap_or_default()
}

fn save(app: &AppHandle, cases: &[RecentCase]) -> Result<(), String> {
    let file = file(app).ok_or("Pasta de configuração não encontrada.")?;
    if let Some(folder) = file.parent() {
        fs::create_dir_all(folder).map_err(|e| e.to_string())?;
    }
    fs::write(file, serde_json::to_vec_pretty(cases).map_err(|e| e.to_string())?).map_err(|e| e.to_string())
}

/// O mais novo primeiro, sem repetir o caminho.
fn with_case(mut cases: Vec<RecentCase>, case: RecentCase) -> Vec<RecentCase> {
    cases.retain(|c| c.path != case.path);
    cases.insert(0, case);
    cases.truncate(LIMIT);
    cases
}

pub fn remember(app: &AppHandle, case: RecentCase) -> Result<(), String> {
    save(app, &with_case(load(app), case))
}

#[tauri::command]
pub async fn recent_cases(app: AppHandle) -> Vec<RecentCase> {
    let mut cases = load(&app);
    for case in &mut cases {
        case.missing = !case.path.is_file();
    }
    cases
}

/// Tira da lista. O pacote continua no disco.
#[tauri::command]
pub fn forget_case(app: AppHandle, path: PathBuf) -> Result<(), String> {
    let mut cases = load(&app);
    cases.retain(|c| c.path != path);
    save(&app, &cases)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn case(path: &str) -> RecentCase {
        RecentCase {
            name: path.into(),
            path: path.into(),
            collected_at: String::new(),
            size: 1,
            protection: "Encrypted".into(),
            signed: false,
            risk: None,
            missing: false,
        }
    }

    #[test]
    fn newest_first_without_repeats_and_limited() {
        let mut cases = Vec::new();
        for i in 0..30 {
            cases = with_case(cases, case(&format!("{i}")));
        }
        cases = with_case(cases, case("25"));
        assert_eq!(cases.len(), LIMIT);
        assert_eq!(cases[0].path, PathBuf::from("25"));
        assert_eq!(cases.iter().filter(|c| c.path.as_os_str() == "25").count(), 1);
    }
}
