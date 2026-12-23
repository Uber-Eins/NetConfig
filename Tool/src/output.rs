use crate::{AppResult, config::Config, mrs};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

pub(crate) fn export_results(config: &Config, output_dir: &Path) -> AppResult<()> {
    println!("\n===== 暂存输出文件 =====");
    fs::create_dir_all(output_dir)
        .map_err(|error| format!("创建输出目录失败 {:?}: {}", output_dir, error))?;

    let staging_dir = create_work_dir(output_dir, "staging")?;
    let result = (|| {
        generate_client_files(&staging_dir, config)?;

        println!("\n===== 发布输出文件 =====");
        publish_staged_files(&staging_dir, output_dir)
    })();

    finish_with_cleanup(result, &staging_dir)
}

fn generate_client_files(root: &Path, config: &Config) -> AppResult<()> {
    for (name, category) in &config.categories {
        for dir in ["Mihomo", "Surge", "QuantumultX", "Loon", "Egern"] {
            fs::create_dir_all(root.join(dir).join(name))
                .map_err(|e| format!("创建 {dir}/{name} 目录失败: {e}"))?;
        }
        let policy = category.quantumult_policy.as_deref().unwrap_or(name).trim();
        let content = fs::read_to_string(config.temp_dir.join(format!("{name}.list")))
            .map_err(|e| format!("读取 {name} 失败: {e}"))?;
        let mut mihomo = String::new();
        let mut domain_mrs = Vec::new();
        let mut ip_mrs = Vec::new();
        let mut domains = String::new();
        let mut surge = String::new();
        let mut egern = EgernRules::default();
        let mut loon = String::new();
        let mut quantumult = String::new();
        let mut skipped = BTreeSet::new();

        for line in content.lines() {
            let Some((kind, rest)) = line.split_once(',') else {
                skipped.insert("未知行".to_owned());
                continue;
            };
            let upper;
            let mut kind = kind.trim();
            if kind.bytes().any(|c| c.is_ascii_lowercase()) {
                upper = kind.to_ascii_uppercase();
                kind = &upper;
            }
            let value = rest.split(',').next().unwrap_or_default().trim();
            if !egern.add(kind, rest, value) {
                skipped.insert(format!("Egern/{kind}"));
            }
            if mihomo_supported(kind, rest, 0) {
                match kind {
                    "DOMAIN" if category.mem_optimise => domain_mrs.push(value.to_owned()),
                    "DOMAIN-SUFFIX" if category.mem_optimise => {
                        domain_mrs.push(format!("+.{value}"))
                    }
                    "IP-CIDR" | "IP-CIDR6" if category.mem_optimise => {
                        ip_mrs.push(value.to_owned())
                    }
                    _ => writeln!(mihomo, "{kind},{}", rest.trim()).unwrap(),
                }
            } else {
                skipped.insert(format!("Mihomo/{kind}"));
            }
            let qx = match kind {
                "DOMAIN" => Some("host"),
                "DOMAIN-SUFFIX" => Some("host-suffix"),
                "DOMAIN-KEYWORD" => Some("host-keyword"),
                "DOMAIN-WILDCARD" => Some("host-wildcard"),
                "IP-CIDR" => Some("ip-cidr"),
                "IP-CIDR6" => Some("ip6-cidr"),
                "IP-ASN" => Some("ip-asn"),
                "GEOIP" => Some("geoip"),
                "USER-AGENT" => Some("user-agent"),
                _ => None,
            };
            if let Some(tag) = qx {
                writeln!(quantumult, "{tag},{value},{policy}").unwrap();
            } else {
                skipped.insert(format!("QuantumultX/{kind}"));
            }
            if qx.is_some() || kind == "URL-REGEX" {
                loon.push_str(line);
                loon.push('\n');
            } else {
                skipped.insert(format!("Loon/{kind}"));
            }
            match kind {
                "DOMAIN" | "DOMAIN-SUFFIX" => {
                    if kind == "DOMAIN-SUFFIX" {
                        domains.push('.');
                    }
                    domains.push_str(value);
                    domains.push('\n');
                }
                "DOMAIN-KEYWORD" | "DOMAIN-WILDCARD" | "IP-CIDR" | "IP-CIDR6" | "IP-ASN"
                | "GEOIP" | "USER-AGENT" | "URL-REGEX" | "PROCESS-NAME" | "AND" | "OR" | "NOT"
                | "DEST-PORT" | "SRC-IP" | "PROTOCOL" => {
                    surge.push_str(line);
                    surge.push('\n');
                }
                _ => {
                    skipped.insert(format!("Surge/{kind}"));
                }
            }
        }
        if !skipped.is_empty() {
            eprintln!("[{name}] 以下类型仅在不支持的平台跳过: {skipped:?}");
        }
        let dir = root.join("Mihomo").join(name);
        let yaml = dir.join(format!("{name}.yaml"));
        if !domain_mrs.is_empty() {
            mrs::write_domain_rules(&domain_mrs, &dir.join(format!("{name}-domain.mrs")))?;
        }
        if !ip_mrs.is_empty() {
            mrs::write_ipcidr_rules(&ip_mrs, &dir.join(format!("{name}-ipcidr.mrs")))?;
        }
        let (output, _) = build_yaml_payload(&mihomo);
        fs::write(&yaml, output).map_err(|e| format!("写入 {} 失败: {e}", yaml.display()))?;
        let path = root.join("Egern").join(name).join(format!("{name}.yaml"));
        let output = serde_yaml_ng::to_string(&egern)
            .map_err(|e| format!("序列化 Egern/{name} 失败: {e}"))?;
        fs::write(&path, output).map_err(|e| format!("写入 {} 失败: {e}", path.display()))?;
        for (dir, suffix, body) in [
            ("QuantumultX", "", quantumult),
            ("Surge", "_Domain", domains),
            ("Surge", "", surge),
            ("Loon", "", loon),
        ] {
            let path = root
                .join(dir)
                .join(name)
                .join(format!("{name}{suffix}.list"));
            if path.exists() {
                return Err(format!("输出文件名冲突: {}", path.display()));
            }
            fs::write(&path, body).map_err(|e| format!("写入 {} 失败: {e}", path.display()))?;
        }
    }
    Ok(())
}

#[derive(Default, serde::Serialize)]
struct EgernRules<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    no_resolve: Option<bool>,
    #[serde(flatten)]
    sets: BTreeMap<&'static str, Vec<&'a str>>,
}

impl<'a> EgernRules<'a> {
    fn add(&mut self, kind: &str, rest: &'a str, value: &'a str) -> bool {
        let (key, value) = match kind {
            "DOMAIN" => ("domain_set", value),
            "DOMAIN-SUFFIX" => ("domain_suffix_set", value),
            "DOMAIN-KEYWORD" => ("domain_keyword_set", value),
            "DOMAIN-WILDCARD" => ("domain_wildcard_set", value),
            "DOMAIN-REGEX" => ("domain_regex_set", rest.trim()),
            "URL-REGEX" => ("url_regex_set", rest.trim()),
            "USER-AGENT" => ("user_agent_set", rest.trim()),
            "DEST-PORT" | "DST-PORT" => ("dest_port_set", rest.trim()),
            "SSID" => ("ssid_set", rest.trim()),
            "BSSID" => ("bssid_set", rest.trim()),
            "CELLULAR" => ("cellular_set", value),
            "PROTOCOL" | "NETWORK" => {
                let protocol = ["tcp", "udp", "http", "https", "quic", "stun"]
                    .into_iter()
                    .find(|p| value.eq_ignore_ascii_case(p));
                let Some(protocol) = protocol else {
                    return false;
                };
                ("protocol_set", protocol)
            }
            "IP-CIDR" => ("ip_cidr_set", value),
            "IP-CIDR6" => ("ip_cidr6_set", value),
            "IP-ASN" => ("asn_set", value),
            "GEOIP" => ("geoip_set", value),
            _ => return false,
        };
        if value.is_empty() {
            return false;
        }
        // Egern 只有集合级开关，不能禁止其他 IP 规则所需的解析。
        if matches!(kind, "IP-CIDR" | "IP-CIDR6" | "IP-ASN" | "GEOIP") {
            let skip = rest
                .split(',')
                .skip(1)
                .any(|s| s.trim().eq_ignore_ascii_case("no-resolve"));
            *self.no_resolve.get_or_insert(true) &= skip;
        }
        self.sets.entry(key).or_default().push(value);
        true
    }
}

// Mihomo classical provider 不接受 MATCH、RULE-SET 或 SUB-RULE。
fn mihomo_supported(kind: &str, rest: &str, depth: usize) -> bool {
    if rest.trim().is_empty() || depth > 32 {
        return false;
    }
    match kind {
        "DOMAIN"
        | "DOMAIN-SUFFIX"
        | "DOMAIN-KEYWORD"
        | "DOMAIN-REGEX"
        | "DOMAIN-WILDCARD"
        | "GEOSITE"
        | "GEOIP"
        | "SRC-GEOIP"
        | "IP-ASN"
        | "SRC-IP-ASN"
        | "IP-CIDR"
        | "IP-CIDR6"
        | "SRC-IP-CIDR"
        | "IP-SUFFIX"
        | "SRC-IP-SUFFIX"
        | "SRC-PORT"
        | "DST-PORT"
        | "IN-PORT"
        | "DSCP"
        | "PROCESS-NAME"
        | "PROCESS-PATH"
        | "PROCESS-NAME-REGEX"
        | "PROCESS-PATH-REGEX"
        | "PROCESS-NAME-WILDCARD"
        | "PROCESS-PATH-WILDCARD"
        | "NETWORK"
        | "UID"
        | "IN-TYPE"
        | "IN-USER"
        | "IN-NAME"
        | "REMATCH-NAME" => true,
        "AND" | "OR" | "NOT" => {
            // 仅拆最外层条件。任一子规则不兼容时丢弃整个表达式。
            let Some(group) = rest
                .trim()
                .strip_prefix('(')
                .and_then(|s| s.strip_suffix(')'))
            else {
                return false;
            };
            let mut level = 0usize;
            let mut start = 0;
            let mut count = 0;
            let mut escaped = false;
            for (i, ch) in group.char_indices().chain([(group.len(), ',')]) {
                if escaped {
                    escaped = false;
                    continue;
                }
                match ch {
                    '\\' => escaped = true,
                    '(' => level += 1,
                    ')' if level == 0 => return false,
                    ')' => level -= 1,
                    ',' if level == 0 => {
                        let Some((tag, value)) = group[start..i]
                            .trim()
                            .strip_prefix('(')
                            .and_then(|s| s.strip_suffix(')'))
                            .and_then(|s| s.split_once(','))
                        else {
                            return false;
                        };
                        if !mihomo_supported(tag.trim(), value, depth + 1) {
                            return false;
                        }
                        count += 1;
                        start = i + 1;
                    }
                    _ => {}
                }
            }
            start == group.len() + 1 && count > 0 && (kind != "NOT" || count == 1)
        }
        _ => false,
    }
}

#[derive(Debug)]
struct PublishEntry {
    staged_path: PathBuf,
    destination: PathBuf,
    backup_path: PathBuf,
    had_existing_file: bool,
}

fn create_work_dir(output_dir: &Path, label: &str) -> AppResult<PathBuf> {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|error| format!("系统时间无效: {}", error))?
        .as_nanos();

    for attempt in 0..100_u8 {
        let path = output_dir.join(format!(
            ".seshat-{label}-{}-{nonce}-{attempt}",
            std::process::id()
        ));
        match fs::create_dir(&path) {
            Ok(()) => return Ok(path),
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(error) => {
                return Err(format!("创建工作目录失败 {:?}: {}", path, error));
            }
        }
    }

    Err(format!("无法在 {:?} 下创建唯一工作目录", output_dir))
}

fn finish_with_cleanup(result: AppResult<()>, directory: &Path) -> AppResult<()> {
    let cleanup = fs::remove_dir_all(directory)
        .map_err(|error| format!("清理工作目录失败 {:?}: {}", directory, error));

    match (result, cleanup) {
        (Ok(()), Ok(())) => Ok(()),
        (Err(error), Ok(())) => Err(error),
        (Ok(()), Err(cleanup_error)) => Err(cleanup_error),
        (Err(error), Err(cleanup_error)) => Err(format!("{}；{}", error, cleanup_error)),
    }
}

fn publish_staged_files(staging_dir: &Path, output_dir: &Path) -> AppResult<()> {
    let staged_files = list_files_recursively(staging_dir)?;
    let backup_dir = create_work_dir(output_dir, "backup")?;
    let result =
        publish_staged_files_with_backup(staging_dir, output_dir, &backup_dir, staged_files);

    match result {
        Ok(()) => finish_with_cleanup(Ok(()), &backup_dir),
        Err(error) => match list_files_recursively(&backup_dir) {
            Ok(files) if files.is_empty() => finish_with_cleanup(Err(error), &backup_dir),
            Ok(_) => Err(format!(
                "{}；旧输出备份已保留在 {}",
                error,
                backup_dir.display()
            )),
            Err(inspect_error) => Err(format!(
                "{}；无法确认备份目录状态，已保留 {}: {}",
                error,
                backup_dir.display(),
                inspect_error
            )),
        },
    }
}

fn publish_staged_files_with_backup(
    staging_dir: &Path,
    output_dir: &Path,
    backup_dir: &Path,
    staged_files: Vec<PathBuf>,
) -> AppResult<()> {
    let mut entries = Vec::with_capacity(staged_files.len());

    for staged_path in staged_files {
        let relative = staged_path
            .strip_prefix(staging_dir)
            .map_err(|error| format!("无法解析暂存文件路径 {:?}: {}", staged_path, error))?;
        let destination = output_dir.join(relative);
        let backup_path = backup_dir.join(relative);
        let had_existing_file = match fs::symlink_metadata(&destination) {
            Ok(metadata) if metadata.is_dir() => {
                return Err(format!("输出文件目标是目录: {:?}", destination));
            }
            Ok(_) => true,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
            Err(error) => {
                return Err(format!("检查输出文件失败 {:?}: {}", destination, error));
            }
        };

        entries.push(PublishEntry {
            staged_path,
            destination,
            backup_path,
            had_existing_file,
        });
    }

    let mut backed_up = 0usize;
    for entry in entries.iter().filter(|entry| entry.had_existing_file) {
        if let Some(parent) = entry.backup_path.parent()
            && let Err(error) = fs::create_dir_all(parent)
        {
            let rollback = restore_backups(&entries, backed_up);
            return Err(with_rollback_error(
                format!("创建备份目录失败 {:?}: {}", parent, error),
                rollback,
            ));
        }

        if let Err(error) = fs::rename(&entry.destination, &entry.backup_path) {
            let rollback = restore_backups(&entries, backed_up);
            return Err(with_rollback_error(
                format!(
                    "备份旧输出失败 {:?} -> {:?}: {}",
                    entry.destination, entry.backup_path, error
                ),
                rollback,
            ));
        }
        backed_up += 1;
    }

    for (installed, entry) in entries.iter().enumerate() {
        if let Some(parent) = entry.destination.parent()
            && let Err(error) = fs::create_dir_all(parent)
        {
            let rollback = rollback_publication(&entries, installed, backed_up);
            return Err(with_rollback_error(
                format!("创建输出目录失败 {:?}: {}", parent, error),
                rollback,
            ));
        }

        if let Err(error) = fs::rename(&entry.staged_path, &entry.destination) {
            let rollback = rollback_publication(&entries, installed, backed_up);
            return Err(with_rollback_error(
                format!(
                    "发布输出失败 {:?} -> {:?}: {}",
                    entry.staged_path, entry.destination, error
                ),
                rollback,
            ));
        }
    }

    for entry in &entries {
        println!("已发布: {}", entry.destination.display());
    }

    Ok(())
}

fn list_files_recursively(root: &Path) -> AppResult<Vec<PathBuf>> {
    let mut directories = vec![root.to_path_buf()];
    let mut files = Vec::new();

    while let Some(directory) = directories.pop() {
        for entry in fs::read_dir(&directory)
            .map_err(|error| format!("读取暂存目录失败 {:?}: {}", directory, error))?
        {
            let entry =
                entry.map_err(|error| format!("读取暂存目录项失败 {:?}: {}", directory, error))?;
            let file_type = entry
                .file_type()
                .map_err(|error| format!("读取暂存文件类型失败 {:?}: {}", entry.path(), error))?;
            if file_type.is_dir() {
                directories.push(entry.path());
            } else if file_type.is_file() {
                files.push(entry.path());
            } else {
                return Err(format!("暂存目录包含不支持的文件类型: {:?}", entry.path()));
            }
        }
    }

    files.sort_unstable();
    Ok(files)
}

fn rollback_publication(
    entries: &[PublishEntry],
    installed: usize,
    backed_up: usize,
) -> AppResult<()> {
    let mut errors = Vec::new();

    for entry in entries[..installed].iter().rev() {
        if let Some(parent) = entry.staged_path.parent()
            && let Err(error) = fs::create_dir_all(parent)
        {
            errors.push(format!("重建暂存目录 {:?} 失败: {}", parent, error));
            continue;
        }
        if let Err(error) = fs::rename(&entry.destination, &entry.staged_path) {
            errors.push(format!(
                "撤回新输出失败 {:?} -> {:?}: {}",
                entry.destination, entry.staged_path, error
            ));
        }
    }

    if let Err(error) = restore_backups(entries, backed_up) {
        errors.push(error);
    }

    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors.join("；"))
    }
}

fn restore_backups(entries: &[PublishEntry], backed_up: usize) -> AppResult<()> {
    let mut errors = Vec::new();
    let backed_up_entries = entries
        .iter()
        .filter(|entry| entry.had_existing_file)
        .take(backed_up)
        .collect::<Vec<_>>();

    for entry in backed_up_entries.into_iter().rev() {
        if let Err(error) = fs::rename(&entry.backup_path, &entry.destination) {
            errors.push(format!(
                "恢复旧输出失败 {:?} -> {:?}: {}",
                entry.backup_path, entry.destination, error
            ));
        }
    }

    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors.join("；"))
    }
}

fn with_rollback_error(error: String, rollback: AppResult<()>) -> String {
    match rollback {
        Ok(()) => error,
        Err(rollback_error) => format!("{}；回滚失败: {}", error, rollback_error),
    }
}

fn build_yaml_payload(content: &str) -> (String, usize) {
    let payload: Vec<&str> = content
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .collect();

    build_yaml_from_rules(&payload)
}

fn build_yaml_from_rules<T: AsRef<str>>(payload: &[T]) -> (String, usize) {
    if payload.is_empty() {
        return ("payload: []\n".to_owned(), 0);
    }
    let mut output = String::with_capacity(payload.len() * 40 + 16);
    output.push_str("payload:\n");
    for rule in payload {
        output.push_str("  - ");
        output.push_str(&yaml_quote(rule.as_ref()));
        output.push('\n');
    }

    (output, payload.len())
}

fn yaml_quote(value: &str) -> String {
    let escaped = value.replace('\'', "''");
    format!("'{escaped}'")
}

#[cfg(test)]
mod tests {
    use super::{build_yaml_payload, yaml_quote};

    #[test]
    fn build_yaml_payload_keeps_all_non_comment_rules() {
        let (yaml, count) = build_yaml_payload(
            r#"
# comment
DOMAIN,example.com
PROCESS-NAME,Firefox
DOMAIN-REGEX,^ad[sx]?\.
"#,
        );

        assert_eq!(count, 3);
        assert!(yaml.contains("  - 'DOMAIN,example.com'\n"));
        assert!(yaml.contains("  - 'PROCESS-NAME,Firefox'\n"));
        assert!(yaml.contains("  - 'DOMAIN-REGEX,^ad[sx]?\\.'\n"));
    }

    #[test]
    fn yaml_quote_escapes_single_quotes() {
        assert_eq!(yaml_quote("DOMAIN,foo'bar.com"), "'DOMAIN,foo''bar.com'");
    }
}
