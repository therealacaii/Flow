use crate::{Code, Result};
use flow_formats::Profile;
use flow_policy::Policy;
use flow_protocol::{nonce, private_dir, uid, MAX_IMPORT};
use serde::{Deserialize, Serialize};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use zeroize::Zeroizing;

const SECRET: &str = "/usr/bin/secret-tool";
const STATE: &str = "settings-v1.json";

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Settings {
    pub version: u16,
    pub policy: Policy,
    pub revision: u64,
    pub monitor: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub archive_apps: bool,
    pub selected: usize,
    pub wallet_ref: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub catalog: Option<u64>,
    #[serde(default)]
    pub tunnel_pending: Option<u64>,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            version: 1,
            policy: Policy::default(),
            revision: 0,
            monitor: true,
            archive_apps: false,
            selected: 0,
            wallet_ref: None,
            catalog: None,
            tunnel_pending: None,
        }
    }
}

pub fn state_dir() -> Result<PathBuf> {
    let path = std::env::var_os("XDG_STATE_HOME")
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".local/state")))
        .filter(|p| p.is_absolute())
        .ok_or("state_unavailable")?
        .join("flow");
    private_dir(&path).map_err(|_| "private_state_required")?;
    Ok(path)
}

fn validate_file(path: &Path) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(m) if m.is_file() && m.uid() == uid() && m.mode() & 0o077 == 0 && m.nlink() == 1 => {
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        _ => Err("unsafe_state_file"),
    }
}

pub fn database(dir: &Path, name: &str) -> Result<PathBuf> {
    for suffix in ["", "-wal", "-shm", "-journal"] {
        validate_file(&dir.join(format!("{name}{suffix}")))?;
    }
    Ok(dir.join(name))
}

/// Keep initialization separate from the user's editable policy. A missing
/// ledger after a successful start is a storage error, not a fresh allowance.
pub fn open_budget(dir: &Path) -> Result<flow_history::Budget> {
    let path = database(dir, "quota.sqlite")?;
    let old_marker = dir.join("quota-v1.ready");
    let marker = dir.join("quota-v2.ready");
    validate_file(&old_marker)?;
    validate_file(&marker)?;
    let established = if marker.try_exists().map_err(|_| "budget_unavailable")? {
        2
    } else if old_marker.try_exists().map_err(|_| "budget_unavailable")? {
        1
    } else {
        0
    };
    if established < 2 {
        database(dir, "quota-before-v2.sqlite")?;
    }
    if established == 0 {
        database(dir, "quota-before-v1.sqlite")?;
        if !path.try_exists().map_err(|_| "budget_unavailable")? {
            for name in [
                STATE,
                "quota-before-v1.sqlite",
                "quota-before-v2.sqlite",
                "quota.sqlite-wal",
                "quota.sqlite-shm",
                "quota.sqlite-journal",
            ] {
                if dir
                    .join(name)
                    .try_exists()
                    .map_err(|_| "budget_unavailable")?
                {
                    return Err("budget_unavailable");
                }
            }
        }
    }
    let budget = flow_history::Budget::open_versioned(&path, established)
        .map_err(|_| "budget_unavailable")?;
    if established < 2 {
        OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(&marker)
            .and_then(|f| f.sync_all())
            .and_then(|_| File::open(dir)?.sync_all())
            .map_err(|_| "budget_unavailable")?;
    }
    Ok(budget)
}

impl Settings {
    pub fn load(dir: &Path) -> Result<Self> {
        let path = dir.join(STATE);
        validate_file(&path)?;
        let file = match File::open(path) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Self::default()),
            Err(_) => return Err("unreadable_settings"),
        };
        if file.metadata().map_err(|_| "unreadable_settings")?.len() > 1024 * 1024 {
            return Err("invalid_settings");
        }
        let settings: Self = serde_json::from_reader(file).map_err(|_| "invalid_settings")?;
        if settings.version != 1
            || settings.catalog == Some(0)
            || settings
                .wallet_ref
                .as_ref()
                .is_some_and(|s| s.len() != 32 || !s.bytes().all(|c| c.is_ascii_hexdigit()))
        {
            return Err("unsupported_settings");
        }
        settings.policy.validate().map_err(|_| "invalid_policy")?;
        Ok(settings)
    }

    pub fn save(&self, dir: &Path) -> Result<()> {
        let target = dir.join(STATE);
        validate_file(&target)?;
        let temp = dir.join(format!(
            "pending-{:016x}",
            nonce().map_err(|_| "random_unavailable")?
        ));
        let data = serde_json::to_vec(self).map_err(|_| "invalid_settings")?;
        if data.len() > 1024 * 1024 {
            return Err("settings_too_large");
        }
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temp)
            .map_err(|_| "settings_write_failed")?;
        if f.write_all(&data)
            .and_then(|_| f.sync_all())
            .and_then(|_| fs::rename(&temp, &target))
            .is_err()
        {
            let _ = fs::remove_file(temp);
            return Err("settings_write_failed");
        }
        File::open(dir)
            .and_then(|d| d.sync_all())
            .map_err(|_| "settings_sync_failed")
    }
}

pub fn wallet_installed() -> bool {
    Path::new(SECRET).is_file() && std::env::var_os("DBUS_SESSION_BUS_ADDRESS").is_some()
}

// Each import gets a fresh reference, so even a failed settings replacement
// cannot overwrite the previous subscription. No plaintext fallback.
pub fn remember(text: &str) -> Result<String> {
    if !wallet_installed() {
        return Err("wallet_unavailable");
    }
    let id = format!(
        "{:016x}{:016x}",
        nonce().map_err(|_| "random_unavailable")?,
        nonce().map_err(|_| "random_unavailable")?
    );
    let result = controlled(
        SECRET,
        &[
            "store",
            "--label=Flow VPN",
            "application",
            "flowvpn",
            "profile",
            &id,
        ],
        Some(text.as_bytes()),
        0,
        "wallet_unavailable",
    );
    if let Err(code) = result {
        // A timeout can race the provider's final write. The reference is
        // unique to this attempt and has never been committed to settings.
        let _ = forget(&id);
        return Err(code);
    }
    Ok(id)
}

pub fn forget(reference: &str) -> Result<()> {
    if reference.len() != 32 || !reference.bytes().all(|c| c.is_ascii_hexdigit()) {
        return Err("invalid_wallet_ref");
    }
    controlled(
        SECRET,
        &["clear", "application", "flowvpn", "profile", reference],
        None,
        0,
        "wallet_cleanup_failed",
    )
    .map(drop)
}

pub fn unlock(reference: &str) -> Result<Vec<Profile>> {
    if !wallet_installed() {
        return Err("wallet_unavailable");
    }
    let data = controlled(
        SECRET,
        &["lookup", "application", "flowvpn", "profile", reference],
        None,
        MAX_IMPORT + 1,
        "wallet_locked",
    )?;
    parse(
        std::str::from_utf8(&data)
            .map_err(|_| "invalid_profile")?
            .trim_end(),
    )
}

pub fn parse(input: &str) -> Result<Vec<Profile>> {
    if input.is_empty() || input.len() > MAX_IMPORT || input.contains('\0') {
        return Err("invalid_profile");
    }
    flow_formats::parse(input)
        .map_err(|_| "invalid_profile")
        .and_then(|p| {
            if (1..=4096).contains(&p.len()) {
                Ok(p)
            } else {
                Err("invalid_profile")
            }
        })
}

pub fn subscribe(input: &str) -> Result<Zeroizing<String>> {
    let input = input.trim();
    if input.len() > 8192
        || input.contains(['"', '\\'])
        || input.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err("invalid_subscription");
    }
    let url = url::Url::parse(input).map_err(|_| "invalid_subscription")?;
    if url.scheme() != "https"
        || url.host().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
    {
        return Err("invalid_subscription");
    }
    let config = Zeroizing::new(format!("url = \"{}\"\n", url.as_str()));
    let mut data = controlled(
        "/usr/bin/curl",
        &[
            "-q",
            "--globoff",
            "--silent",
            "--fail",
            "--proto",
            "=https",
            "--max-filesize",
            "2097152",
            "--max-time",
            "18",
            "--connect-timeout",
            "6",
            "--write-out",
            "%{http_code}",
            "--config",
            "-",
        ],
        Some(config.as_bytes()),
        MAX_IMPORT + 3,
        "subscription_failed",
    )?;
    // curl --fail only covers HTTP errors. In particular a 3xx response
    // can include a syntactically valid profile and must not replace a list.
    let end = data.len().checked_sub(3).ok_or("subscription_failed")?;
    if &data[end..] != b"200" {
        return Err("subscription_failed");
    }
    data.truncate(end);
    String::from_utf8(std::mem::take(&mut *data))
        .map(Zeroizing::new)
        .map_err(|_| "invalid_profile")
}

fn controlled(
    binary: &str,
    args: &[&str],
    input: Option<&[u8]>,
    max: usize,
    code: Code,
) -> Result<Zeroizing<Vec<u8>>> {
    let mut cmd = Command::new("/usr/bin/timeout");
    cmd.args(["--kill-after=1", "21", binary])
        .args(args)
        .stdin(if input.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    if binary != SECRET {
        cmd.env_clear();
    }
    let mut child = cmd.spawn().map_err(|_| code)?;
    let mut output = Zeroizing::new(Vec::new());
    let transfer = || -> std::io::Result<()> {
        if let Some(buf) = input {
            child.stdin.take().unwrap().write_all(buf)?;
        }
        child
            .stdout
            .take()
            .unwrap()
            .take((max + 1) as u64)
            .read_to_end(&mut output)?;
        Ok(())
    };
    let mut transfer = transfer;
    let ok = transfer().is_ok() && output.len() <= max;
    if !ok {
        let _ = child.kill();
    }
    if !child.wait().map_err(|_| code)?.success() || !ok {
        return Err(code);
    }
    Ok(output)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn never_clobbers_a_damaged_or_symlinked_settings_file() {
        let dir = std::env::temp_dir().join(format!("flow-{}", nonce().unwrap()));
        private_dir(&dir).unwrap();
        let target = dir.join(STATE);
        let mut cfg = Settings::load(&dir).unwrap();
        cfg.revision = 13;
        cfg.save(&dir).unwrap();
        assert_eq!(Settings::load(&dir).unwrap().revision, 13);
        fs::write(&target, b"bad").unwrap();
        assert!(Settings::load(&dir).is_err());
        assert_eq!(fs::read(&target).unwrap(), b"bad");
        let link = dir.join("old");
        fs::rename(&target, &link).unwrap();
        std::os::unix::fs::symlink(&link, &target).unwrap();
        assert!(cfg.save(&dir).is_err());
        assert!(Settings::load(&dir).is_err());
        fs::remove_dir_all(&dir).unwrap();
    }
    #[test]
    fn rejects_non_https_and_config_injection_without_network() {
        for u in [
            "http://localhost",
            "https://u:p@localhost/",
            "https://a/\"\nurl=file:///etc",
            "file:///etc",
        ] {
            assert!(matches!(subscribe(u), Err("invalid_subscription")));
        }
    }
}
