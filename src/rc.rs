// SPDX-License-Identifier: AGPL-3.0-only

//! `.rgxrc` config-file loader.
//!
//! Searches `$RGX_CONFIG_PATH`, `./.rgxrc`, `~/.rgxrc`, and `~/.config/rgx/rgxrc`
//! (first existing file wins), prepending parsed tokens before CLI arguments.

use std::io::Read as _;
use std::path::PathBuf;

const MAX_RC_BYTES: u64 = 1 << 20;
const MAX_RC_TOKENS: usize = 4096;

pub(crate) fn load_path(path: &std::path::Path) -> std::result::Result<Vec<String>, String> {
    let file = std::fs::File::open(path)
        .map_err(|e| format!("failed to read config file '{}': {e}", path.display()))?;
    let meta = file
        .metadata()
        .map_err(|e| format!("failed to inspect config file '{}': {e}", path.display()))?;
    if !meta.is_file() {
        return Err(format!(
            "config path '{}' is not a regular file",
            path.display()
        ));
    }
    let mut bytes = Vec::with_capacity((meta.len().min(MAX_RC_BYTES)) as usize);
    file.take(MAX_RC_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("failed to read config file '{}': {e}", path.display()))?;
    if bytes.len() as u64 > MAX_RC_BYTES {
        return Err(format!(
            "config file '{}' exceeds maximum size ({MAX_RC_BYTES} bytes)",
            path.display()
        ));
    }
    let text = std::str::from_utf8(&bytes).map_err(|_| {
        format!(
            "config file '{}' is not valid UTF-8; ignoring",
            path.display()
        )
    })?;
    let mut tokens = Vec::new();
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut buf = String::new();
        let mut quote: Option<char> = None;
        let mut token_start = true;
        for c in line.chars() {
            match (quote, c) {
                (Some(q), c) if c == q => {
                    quote = None;
                }
                (None, '"') | (None, '\'') => {
                    quote = Some(c);
                    token_start = false;
                }
                (None, ch) if ch.is_whitespace() => {
                    if !token_start {
                        if tokens.len() >= MAX_RC_TOKENS {
                            return Err(format!(
                                "config file '{}' exceeds maximum token count ({MAX_RC_TOKENS})",
                                path.display()
                            ));
                        }
                        tokens.push(std::mem::take(&mut buf));
                    }
                    token_start = true;
                }
                (_, char) => {
                    buf.push(char);
                    token_start = false;
                }
            }
        }
        if !token_start {
            if tokens.len() >= MAX_RC_TOKENS {
                return Err(format!(
                    "config file '{}' exceeds maximum token count ({MAX_RC_TOKENS})",
                    path.display()
                ));
            }
            tokens.push(buf);
        }
    }
    Ok(tokens)
}

/// Loads tokens from the first `.rgxrc` file found in search order.
pub fn load() -> Vec<String> {
    let path = match locate() {
        Some(p) => p,
        None => return Vec::new(),
    };
    match load_path(&path) {
        Ok(tokens) => tokens,
        Err(msg) => {
            eprintln!("rgx: warning: {msg}");
            Vec::new()
        }
    }
}

pub(crate) fn locate() -> Option<PathBuf> {
    if let Ok(custom) = std::env::var("RGX_CONFIG_PATH") {
        let p = PathBuf::from(custom);
        if p.is_file() {
            return Some(p);
        }
    }
    let cwd_rc = PathBuf::from(".rgxrc");
    if cwd_rc.is_file() {
        return Some(cwd_rc);
    }
    if let Some(home) = home_dir() {
        for rel in [".rgxrc", ".config/rgx/rgxrc"] {
            let candidate = home.join(rel);
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    None
}

fn home_dir() -> Option<PathBuf> {
    if let Ok(h) = std::env::var("HOME")
        && !h.is_empty()
    {
        return Some(PathBuf::from(h));
    }
    if let Ok(w) = std::env::var("USERPROFILE")
        && !w.is_empty()
    {
        return Some(PathBuf::from(w));
    }
    None
}

/// Prepend the config tokens to `argv` so CLI args still win at parse time.
pub fn merge_into(argv: Vec<String>) -> Vec<String> {
    let mut merged = Vec::with_capacity(argv.len());
    let tokens = load();
    let mut iter = argv.into_iter();
    if let Some(prog) = iter.next() {
        merged.push(prog);
        merged.extend(tokens);
    }
    merged.extend(iter);
    merged
}

#[cfg(test)]
mod tests {
    use super::*;
    static ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    #[test]
    fn parses_lines_with_quotes_and_comments() {
        let _g = ENV_LOCK.lock().unwrap();
        let dir = std::env::temp_dir().join(format!(
            "rgx-rc-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join(".rgxrc");
        std::fs::write(
            &path,
            "# a comment\n\
              \n\
              -g '*.log'\n\
              --smart-case\n\
              --ignore-case\n\
              --type-add 'web:html,css,js'\n",
        )
        .unwrap();
        // SAFETY: no other thread reads this env var concurrently in tests.
        unsafe { std::env::set_var("RGX_CONFIG_PATH", &path) };
        let tokens = load();
        unsafe { std::env::remove_var("RGX_CONFIG_PATH") };
        assert_eq!(
            tokens,
            vec![
                "-g".to_string(),
                "*.log".to_string(),
                "--smart-case".to_string(),
                "--ignore-case".to_string(),
                "--type-add".to_string(),
                "web:html,css,js".to_string(),
            ]
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn missing_file_is_silent() {
        let _g = ENV_LOCK.lock().unwrap();
        unsafe { std::env::set_var("RGX_CONFIG_PATH", "/nonexistent/.rgxrc-test") };
        let tokens = load();
        unsafe { std::env::remove_var("RGX_CONFIG_PATH") };
        assert!(tokens.is_empty());
    }

    #[test]
    fn rejects_oversized_and_excess_tokens() {
        let _g = ENV_LOCK.lock().unwrap();
        let dir = std::env::temp_dir().join(format!(
            "rgx-rc-caps-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();

        let big = dir.join("big.rgxrc");
        std::fs::write(&big, vec![b'a'; (MAX_RC_BYTES as usize) + 8]).unwrap();
        let err_big = load_path(&big).unwrap_err();
        assert!(err_big.contains("maximum size"), "{err_big}");

        let many = dir.join("many.rgxrc");
        let content = "--smart-case\n".repeat(MAX_RC_TOKENS + 5);
        std::fs::write(&many, content).unwrap();
        let err_many = load_path(&many).unwrap_err();
        assert!(err_many.contains("maximum token count"), "{err_many}");

        std::fs::remove_dir_all(&dir).ok();
    }
}
