//! Minimal command surface: one TOML configuration and read-only inspection.
pub(crate) mod anchors;
pub(crate) mod config;
pub(crate) mod publication;
mod tak;
mod validate;
use std::path::PathBuf;

pub(crate) fn check_state_root(root: &std::path::Path) -> Result<(), String> {
    if !root.exists() {
        return Ok(());
    }
    for entry in std::fs::read_dir(root).map_err(|e| e.to_string())? {
        let entry = entry.map_err(|e| e.to_string())?;
        let file_type = entry.file_type().map_err(|e| e.to_string())?;
        let valid = match entry.file_name().to_string_lossy().as_ref() {
            "repository-db" => file_type.is_dir(),
            ".panda-rpki.lock" => file_type.is_file(),
            _ => false,
        };
        if !valid {
            return Err(format!(
                "unrecognized state layout at {}; use a fresh state directory",
                root.display()
            ));
        }
    }
    Ok(())
}
pub fn usage() -> String {
    format!(
        "panda-rpki {}\n\nUSAGE:\n  panda-rpki validate --config FILE [--check-config | --print-config]\n  panda-rpki daemon --config FILE [--check-config | --print-config]\n  panda-rpki --help | --version\n\nAll runtime settings belong in TOML. No runtime option or environment overrides.\n\nOPTIONS:\n  --config FILE     Required TOML configuration (also --config=FILE)\n  --check-config    Read-only validation, without network or state writes\n  --print-config    Print effective configuration, defaults and sources as JSON\n  -h, --help        Show this help\n  -V, --version     Show version (top level only)\n",
        crate::VERSION
    )
}
pub fn run<I, S>(args: I) -> Result<i32, String>
where
    I: IntoIterator<Item = S>,
    S: Into<String>,
{
    let args: Vec<String> = args.into_iter().map(Into::into).collect();
    if args.is_empty() {
        print!("{}", usage());
        return Ok(0);
    }
    if args.len() == 1 && ["--help", "-h", "--version", "-V"].contains(&args[0].as_str()) {
        if ["--version", "-V"].contains(&args[0].as_str()) {
            println!("panda-rpki {}", crate::VERSION);
        } else {
            print!("{}", usage());
        }
        return Ok(0);
    }
    let mode = &args[0];
    if !["validate", "daemon"].contains(&mode.as_str()) {
        return Err(format!("unknown command: {mode}"));
    }
    let mut path = None;
    let mut help = false;
    let mut check = false;
    let mut print = false;
    let mut i = 1;
    while i < args.len() {
        let a = &args[i];
        match a.as_str() {
            "--help" | "-h" if !help => help = true,
            "--check-config" if !check => check = true,
            "--print-config" if !print => print = true,
            "--config" if path.is_none() => {
                i += 1;
                let p = args
                    .get(i)
                    .filter(|v| !v.starts_with('-'))
                    .ok_or("--config requires a file")?;
                path = Some(PathBuf::from(p));
            }
            _ if a.starts_with("--config=") && path.is_none() => {
                path = Some(PathBuf::from(&a[9..]))
            }
            _ => {
                return Err(format!(
                    "unsupported or repeated option: {a}; configure runtime settings in TOML and use --config FILE"
                ));
            }
        }
        i += 1;
    }
    if u8::from(help) + u8::from(check) + u8::from(print) > 1 {
        return Err("help, check-config and print-config are mutually exclusive".into());
    }
    if help {
        print!("{}", usage());
        return Ok(0);
    }
    let path = path.ok_or("--config FILE is required")?;
    let (config, effective) = config::Config::load(&path, mode)?;
    if check {
        println!("Configuration valid.");
        return Ok(0);
    }
    if print {
        println!(
            "{}",
            serde_json::to_string_pretty(&effective).map_err(|e| e.to_string())?
        );
        return Ok(0);
    }
    crate::logging::configure(&config.log_level, &config.log_format)?;
    if mode == "daemon" {
        crate::daemon::run(config)
    } else {
        validate::run(config)
    }
}
