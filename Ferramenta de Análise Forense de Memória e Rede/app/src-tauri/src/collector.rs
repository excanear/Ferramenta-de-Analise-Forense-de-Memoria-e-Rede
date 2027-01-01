use crate::cases::{self, RecentCase};
use serde::{Deserialize, Serialize};
use std::{
    fs,
    io::{BufRead, BufReader, Read},
    os::windows::process::CommandExt,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::Mutex,
};
use tauri::{ipc::Channel, AppHandle, Manager};

pub const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const ITEMS: [&str; 8] = ["processes", "connections", "registry", "tasks", "wmi", "startup", "ifeo", "appinit"];

#[derive(Deserialize, Clone, Copy, PartialEq, Debug)]
#[serde(rename_all = "camelCase")]
pub enum Protection {
    Encrypted,
    Hmac,
    None,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Request {
    name: String,
    output: PathBuf,
    overwrite: bool,
    items: Vec<String>,
    protection: Protection,
    password: String,
    certificate: Option<PathBuf>,
    certificate_password: String,
    open_copy: bool,
}

/// Linhas que o coletor escreve com --progress-json.
#[derive(Deserialize, Serialize, Clone, Debug, PartialEq)]
#[serde(tag = "event", rename_all = "lowercase")]
pub enum Event {
    Step { step: String, state: String, text: Option<String>, ms: u64 },
    Package(Package),
    Error { message: String },
}

#[derive(Deserialize, Serialize, Clone, Debug, PartialEq)]
pub struct Package {
    path: PathBuf,
    size: u64,
    protection: String,
    signer: Option<String>,
    fingerprint: Option<String>,
    limitations: Vec<String>,
}

/// No máximo uma coleta por vez.
#[derive(Default)]
pub struct Running(Mutex<State>);

#[derive(Default)]
struct State {
    busy: bool,
    cancelled: bool,
    child: Option<Child>,
}

impl Running {
    pub fn is_busy(&self) -> bool {
        self.0.lock().unwrap().busy
    }

    pub fn cancel(&self) {
        let mut state = self.0.lock().unwrap();
        state.cancelled = state.busy;
        if let Some(child) = &mut state.child {
            let _ = child.kill();
        }
    }
}

#[tauri::command]
pub fn cancel_collection(running: tauri::State<Running>) {
    running.cancel();
}

/// Devolve o pacote gravado, ou null se a pessoa cancelou.
#[tauri::command]
pub async fn start_collection(app: AppHandle, request: Request, progress: Channel<Event>) -> Result<Option<Package>, String> {
    let args = arguments(&request)?;
    check_output(&request)?;
    let running = app.state::<Running>();
    {
        let mut state = running.0.lock().unwrap();
        if state.busy {
            return Err("Já há uma coleta em andamento.".into());
        }
        *state = State { busy: true, ..State::default() };
    }
    let worker = app.clone();
    let result = tauri::async_runtime::spawn_blocking(move || run(&worker, &request, &args, &progress))
        .await
        .map_err(|e| e.to_string())
        .and_then(|r| r);
    running.0.lock().unwrap().busy = false;
    result
}

fn run(app: &AppHandle, request: &Request, args: &[String], progress: &Channel<Event>) -> Result<Option<Package>, String> {
    let collector = std::env::current_exe().map_err(|e| e.to_string())?.with_file_name("ForensicCollector.exe");
    let running = app.state::<Running>();
    let (stdout, stderr) = {
        let mut state = running.0.lock().unwrap();
        if state.cancelled {
            return Ok(None);
        }
        // As senhas vão por variável de ambiente: a linha de comando é visível para outros programas
        let mut child = Command::new(&collector)
            .args(args)
            .env("FPKG_PASSWORD", &request.password)
            .env("FPKG_PFX_PASSWORD", &request.certificate_password)
            .creation_flags(CREATE_NO_WINDOW)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("Não foi possível iniciar o coletor ({}): {e}", collector.display()))?;
        let pipes = (child.stdout.take().unwrap(), child.stderr.take().unwrap());
        state.child = Some(child);
        pipes
    };
    // Lido em paralelo: um canal cheio travaria o coletor
    let errors = std::thread::spawn(move || {
        let mut text = Vec::new();
        let _ = BufReader::new(stderr).read_to_end(&mut text);
        String::from_utf8_lossy(&text).trim().to_string()
    });

    let (mut package, mut failure) = (None, None);
    for line in BufReader::new(stdout).lines().map_while(Result::ok) {
        match serde_json::from_str(&line) {
            Ok(Event::Package(p)) => package = Some(p),
            Ok(Event::Error { message }) => failure = Some(message),
            Ok(step) => drop(progress.send(step)),
            Err(_) => {}
        }
    }
    let errors = errors.join().unwrap_or_default();
    let (child, cancelled) = {
        let mut state = running.0.lock().unwrap();
        (state.child.take(), state.cancelled)
    };
    let finished = child.and_then(|mut c| c.wait().ok()).is_some_and(|s| s.success());

    if let (true, Some(package)) = (finished, package) {
        let case = RecentCase {
            name: request.name.trim().to_string(),
            path: package.path.clone(),
            collected_at: now(),
            size: package.size,
            protection: package.protection.clone(),
            signed: package.signer.is_some(),
            risk: None,
            missing: false,
        };
        // O pacote já está no disco: uma falha na lista de recentes não pode parecer uma coleta perdida
        if let Err(e) = cases::remember(app, case) {
            eprintln!("Casos recentes não atualizados: {e}");
        }
        return Ok(Some(package));
    }
    if cancelled {
        remove_partial(&request.output);
        return Ok(None);
    }
    Err(failure.unwrap_or(if errors.is_empty() { "O coletor parou antes de terminar.".into() } else { errors }))
}

fn now() -> String {
    time::OffsetDateTime::now_utc().format(&time::format_description::well_known::Rfc3339).unwrap_or_default()
}

/// Restos que o coletor deixa se for interrompido durante a gravação.
fn remove_partial(output: &Path) {
    for target in [output.to_path_buf(), output.with_extension("json")] {
        let mut partial = target.into_os_string();
        partial.push(".parcial");
        let _ = fs::remove_file(partial);
    }
}

/// Uma evidência já gravada só é substituída se a pessoa confirmou na janela do Windows.
fn check_output(request: &Request) -> Result<(), String> {
    let output = &request.output;
    if output.is_dir() {
        return Err("O destino é uma pasta. Informe também o nome do arquivo.".into());
    }
    let root = output.ancestors().last().unwrap_or(output.as_path());
    if !root.exists() {
        return Err(format!("A unidade {} não está disponível.", root.display()));
    }
    if output.exists() && !request.overwrite {
        return Err(format!("Já existe um arquivo em {}. Escolha outro nome.", output.display()));
    }
    let copy = output.with_extension("json");
    if request.open_copy && copy.exists() {
        return Err(format!("Já existe um arquivo em {}. Escolha outro nome.", copy.display()));
    }
    Ok(())
}

fn arguments(request: &Request) -> Result<Vec<String>, String> {
    let path = |p: &Path| p.to_str().map(str::to_string).ok_or_else(|| "O caminho tem caracteres inválidos.".to_string());
    if !request.output.is_absolute() {
        return Err("Informe o caminho completo do pacote, começando pela unidade.".into());
    }
    if !request.output.extension().is_some_and(|e| e.eq_ignore_ascii_case("fpkg")) {
        return Err("O nome do pacote precisa terminar em .fpkg.".into());
    }
    if request.items.is_empty() || request.items.iter().any(|i| !ITEMS.contains(&i.as_str())) {
        return Err("Escolha ao menos uma evidência.".into());
    }
    if request.protection != Protection::None && request.password.is_empty() {
        return Err("Defina uma senha para o pacote.".into());
    }

    let mut args = vec![path(&request.output)?, "-".into(), "--progress-json".into(), "--only".into(), request.items.join(",")];
    match request.protection {
        Protection::Encrypted => {}
        Protection::Hmac => args.extend(["--no-encrypt".into(), "--hmac".into()]),
        Protection::None => args.push("--no-encrypt".into()),
    }
    if let Some(certificate) = &request.certificate {
        args.extend(["--sign".into(), "--pfx".into(), path(certificate)?, "--pfx-pass".into(), "-".into()]);
    }
    if request.open_copy {
        args.push("--json".into());
    }
    Ok(args)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request() -> Request {
        Request {
            name: "Caso".into(),
            output: r"C:\Evidências\caso 1.fpkg".into(),
            overwrite: false,
            items: vec!["processes".into(), "ifeo".into()],
            protection: Protection::Encrypted,
            password: "segredo".into(),
            certificate: None,
            certificate_password: String::new(),
            open_copy: false,
        }
    }

    #[test]
    fn passwords_never_reach_the_command_line() {
        let mut r = request();
        r.certificate = Some(r"C:\c.pfx".into());
        r.certificate_password = "outro".into();
        r.open_copy = true;
        assert_eq!(
            arguments(&r).unwrap().join("|"),
            r"C:\Evidências\caso 1.fpkg|-|--progress-json|--only|processes,ifeo|--sign|--pfx|C:\c.pfx|--pfx-pass|-|--json"
        );
    }

    #[test]
    fn rejects_bad_requests() {
        let broken: [fn(&mut Request); 5] = [
            |r| r.output = "caso.fpkg".into(),
            |r| r.output = r"C:\caso.exe".into(),
            |r| r.items.clear(),
            |r| r.items.push("--sign".into()),
            |r| r.password.clear(),
        ];
        for change in broken {
            let mut r = request();
            change(&mut r);
            assert!(arguments(&r).is_err());
        }
    }

    #[test]
    fn protection_options() {
        let mut r = request();
        r.protection = Protection::Hmac;
        assert!(arguments(&r).unwrap().ends_with(&["--no-encrypt".into(), "--hmac".into()]));
        r.protection = Protection::None;
        r.password.clear();
        assert!(arguments(&r).unwrap().ends_with(&["--no-encrypt".into()]));
    }

    #[test]
    fn reads_collector_lines() {
        let step = serde_json::from_str::<Event>(r#"{"event":"step","step":"ifeo","state":"done","text":"0 entradas","ms":12}"#).unwrap();
        assert!(matches!(step, Event::Step { ms: 12, .. }));
        let package = serde_json::from_str::<Event>(
            r#"{"event":"package","path":"C:\\x.fpkg","size":5,"protection":"Encrypted","signer":null,"fingerprint":null,"limitations":["a"]}"#,
        );
        assert!(matches!(package.unwrap(), Event::Package(Package { size: 5, .. })));
    }

    #[test]
    fn unavailable_drive_has_a_clear_message() {
        let mut r = request();
        r.output = r"Q:\x\y.fpkg".into();
        assert!(check_output(&r).unwrap_err().contains("não está disponível"));
    }

    #[test]
    fn existing_evidence_is_kept_unless_confirmed() {
        let folder = std::env::temp_dir().join(format!("dfir-{}", std::process::id()));
        fs::create_dir_all(&folder).unwrap();
        let mut r = request();
        r.output = folder.join("a.fpkg");
        fs::write(&r.output, "x").unwrap();
        let refused = check_output(&r);
        r.overwrite = true;
        let accepted = check_output(&r);
        fs::write(folder.join("a.json"), "x").unwrap();
        r.open_copy = true;
        let copy = check_output(&r);
        fs::remove_dir_all(&folder).unwrap();
        assert!(refused.is_err() && accepted.is_ok() && copy.is_err());
    }
}
