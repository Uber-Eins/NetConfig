use aho_corasick::AhoCorasick;
use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use rayon::prelude::*;
use std::collections::{BTreeMap, HashSet};
use std::fs::File;
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};
use walkdir::WalkDir;

/// 规则类型
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum RuleType {
    Domain(String),
    DomainSuffix(String),
    DomainKeyword(String),
    IpCidr(Ipv4Net),
    IpCidr6(Ipv6Net),
    Other,
}

/// 解析后的规则
#[derive(Debug, Clone)]
struct Rule {
    rule_type: RuleType,
    original_line: String,
}

// 域名已在解析时转小写，只需按标签边界查询父域，不分配子串。
fn parent_covered(name: &str, suffixes: &HashSet<&str>) -> bool {
    name.match_indices('.')
        .any(|(i, _)| suffixes.contains(&name[i + 1..]))
}

/// 解析单行规则
fn parse_rule(line: &str) -> Option<Rule> {
    let line = line.trim_start_matches('\u{feff}').trim();
    if line.is_empty() || line.starts_with('#') {
        return None;
    }

    let mut parts = line.split(',');
    let kind = parts.next()?.trim();
    let rule_type = match parts.next().map(str::trim) {
        Some(v) if kind.eq_ignore_ascii_case("DOMAIN-SUFFIX") => {
            RuleType::DomainSuffix(v.to_lowercase())
        }
        Some(v) if kind.eq_ignore_ascii_case("DOMAIN") => RuleType::Domain(v.to_lowercase()),
        Some(v) if kind.eq_ignore_ascii_case("DOMAIN-KEYWORD") => {
            RuleType::DomainKeyword(v.to_lowercase())
        }
        Some(v) if kind.eq_ignore_ascii_case("IP-CIDR") => {
            v.parse().map_or(RuleType::Other, RuleType::IpCidr)
        }
        Some(v) if kind.eq_ignore_ascii_case("IP-CIDR6") => {
            v.parse().map_or(RuleType::Other, RuleType::IpCidr6)
        }
        _ => RuleType::Other,
    };

    Some(Rule {
        rule_type,
        original_line: line.to_string(),
    })
}

/// 读取单个文件的所有规则
fn read_rules_from_file(file_path: &Path) -> Result<Vec<Rule>, String> {
    let text = std::fs::read_to_string(file_path)
        .map_err(|e| format!("读取规则文件 {file_path:?} 失败: {e}"))?;
    Ok(text.lines().filter_map(parse_rule).collect())
}

/// 扫描目录获取所有规则文件
fn scan_rule_files(base_path: &Path) -> Result<BTreeMap<String, Vec<PathBuf>>, String> {
    let mut files_by_category = BTreeMap::<String, Vec<PathBuf>>::new();

    for entry in WalkDir::new(base_path).sort_by_file_name() {
        let entry = entry.map_err(|error| format!("扫描规则目录失败: {}", error))?;
        if !entry.file_type().is_file() {
            continue;
        }

        // 从路径中提取分类：SPATH/{分类}/file
        let path = entry.path().to_path_buf();
        let relative = path
            .strip_prefix(base_path)
            .map_err(|error| format!("无法解析规则文件路径 {:?}: {}", path, error))?;
        let category = relative
            .components()
            .next()
            .ok_or_else(|| format!("规则文件缺少分类目录: {:?}", path))?
            .as_os_str()
            .to_string_lossy()
            .to_string();
        files_by_category.entry(category).or_default().push(path);
    }

    Ok(files_by_category)
}

/// 单个分类内的去重逻辑
fn deduplicate_category_rules(mut rules: Vec<Rule>) -> Vec<Rule> {
    use RuleType::*;
    let mut domains = HashSet::new();
    let mut suffixes = HashSet::new();
    let mut keywords = HashSet::new();
    let mut others = HashSet::new();
    let mut networks = BTreeMap::new();
    let mut keep = vec![false; rules.len()];

    // 索引借用原始规则，标记后原地压缩。
    for (i, rule) in rules.iter().enumerate() {
        keep[i] = match &rule.rule_type {
            Domain(d) => domains.insert(d.as_str()),
            DomainSuffix(d) => suffixes.insert(d.as_str()),
            DomainKeyword(k) => keywords.insert(k.as_str()),
            Other => others.insert(rule.original_line.as_str()),
            IpCidr(net) => {
                networks.insert(IpNet::V4(net.trunc()), i);
                false
            }
            IpCidr6(net) => {
                networks.insert(IpNet::V6(net.trunc()), i);
                false
            }
        };
    }

    // 规范化后按网络地址、前缀长度排序，父网段排在子网段之前。
    let mut end = None;
    for (net, i) in networks {
        if end.is_none_or(|last| net.broadcast() > last) {
            end = Some(net.broadcast());
            keep[i] = true;
        }
    }

    let matcher = if keywords.is_empty() {
        None
    } else {
        AhoCorasick::new(&keywords).ok()
    };
    let matches_keyword = |name: &str| match &matcher {
        Some(ac) => ac.is_match(name),
        None => keywords.iter().any(|&kw| name.contains(kw)),
    };
    keep.par_iter_mut().zip(&rules).for_each(|(keep, rule)| {
        if !*keep {
            return;
        }
        let name = match &rule.rule_type {
            Domain(d) if suffixes.contains(d.as_str()) => {
                *keep = false;
                return;
            }
            Domain(d) | DomainSuffix(d) => d,
            _ => return,
        };
        *keep = !matches_keyword(name) && !parent_covered(name, &suffixes);
    });
    let mut flags = keep.into_iter();
    rules.retain(|_| flags.next().unwrap());
    rules
}

/// 获取规则的排序权重
fn rule_order(rule: &Rule) -> u8 {
    match &rule.rule_type {
        RuleType::Domain(_) => 0,
        RuleType::DomainSuffix(_) => 1,
        RuleType::DomainKeyword(_) => 2,
        RuleType::IpCidr(_) => 3,
        RuleType::IpCidr6(_) => 4,
        RuleType::Other => 5,
    }
}

/// 写入单个分类的合并规则。
fn write_category_rules(
    category: &str,
    mut rules: Vec<Rule>,
    base_path: &Path,
) -> Result<(), String> {
    rules.par_sort_unstable_by(|left, right| {
        rule_order(left)
            .cmp(&rule_order(right))
            .then_with(|| left.original_line.cmp(&right.original_line))
    });

    let output_path = base_path.join(format!("{}.list", category));
    let line_count = rules.len();

    match File::create(&output_path) {
        Ok(file) => {
            let mut writer = BufWriter::new(file);
            for rule in rules {
                writeln!(writer, "{}", rule.original_line)
                    .map_err(|e| format!("写入文件失败 {:?}: {}", output_path, e))?;
            }
            writer
                .flush()
                .map_err(|e| format!("刷新文件失败 {:?}: {}", output_path, e))?;
            println!("已写入: {} ({} 条规则)", output_path.display(), line_count);
        }
        Err(e) => {
            return Err(format!("无法写入文件 {:?}: {}", output_path, e));
        }
    }

    Ok(())
}

/// 运行去重处理
///
/// # Arguments
/// * `base_path` - 规则文件所在的基础路径
///
/// # Returns
/// * `Ok(())` - 成功
/// * `Err(String)` - 错误信息
pub fn run(base_path: &Path) -> Result<(), String> {
    if !base_path.exists() {
        return Err(format!("路径不存在: {}", base_path.display()));
    }

    println!("扫描规则文件: {}", base_path.display());

    // 扫描所有规则文件
    let files_by_category = scan_rule_files(base_path)?;
    let file_count = files_by_category.values().map(Vec::len).sum::<usize>();
    println!("找到 {} 个规则文件", file_count);

    let mut total_rules = 0usize;
    let mut after_dedup = 0usize;

    println!("按分类读取和去重中...");
    for (category, files) in files_by_category {
        let rule_batches: Result<Vec<Vec<Rule>>, String> = files
            .par_iter()
            .map(|file_path| read_rules_from_file(file_path))
            .collect();
        let rule_batches = rule_batches?;
        let category_rule_count = rule_batches.iter().map(Vec::len).sum::<usize>();
        let mut rules = Vec::with_capacity(category_rule_count);
        for batch in rule_batches {
            rules.extend(batch);
        }

        total_rules += category_rule_count;
        let deduped_rules = deduplicate_category_rules(rules);
        after_dedup += deduped_rules.len();
        write_category_rules(&category, deduped_rules, base_path)?;
    }

    println!("\n========== 统计信息 ==========");
    println!("处理文件数: {}", file_count);
    println!("原始规则数: {}", total_rules);
    println!("去重后规则数: {}", after_dedup);
    println!("移除重复项: {}", total_rules - after_dedup);
    if total_rules > 0 {
        println!(
            "压缩率: {:.2}%",
            (1.0 - after_dedup as f64 / total_rules as f64) * 100.0
        );
    }
    println!("================================\n");

    println!("去重完成!");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_suffix_boundaries() {
        let suffixes = HashSet::from(["test.com"]);
        assert!(!parent_covered("test.com", &suffixes));
        assert!(parent_covered("1.test.com", &suffixes));
        assert!(parent_covered("a.b.test.com", &suffixes));
        assert!(!parent_covered("test.org", &suffixes));
        assert!(!parent_covered("nottest.com", &suffixes));
    }

    #[test]
    fn test_suffix_coverage() {
        let rules = [
            "DOMAIN,test.com",
            "DOMAIN-SUFFIX,test.com",
            "DOMAIN-SUFFIX,com",
            "DOMAIN-SUFFIX,example.com",
            "DOMAIN-SUFFIX,COM",
        ];
        let result = deduplicate_category_rules(rules.into_iter().filter_map(parse_rule).collect());
        assert_eq!(result.len(), 1);
        assert_eq!(result[0].original_line, "DOMAIN-SUFFIX,com");
    }

    #[test]
    fn test_cidr_dedup() {
        let rules = vec![
            parse_rule("IP-CIDR,10.0.0.0/8").unwrap(),
            parse_rule("IP-CIDR,10.0.0.0/24").unwrap(),
            parse_rule("IP-CIDR,10.0.1.0/24").unwrap(),
            parse_rule("IP-CIDR,192.168.0.0/16").unwrap(),
            parse_rule("IP-CIDR6,2001:db8::/32").unwrap(),
            parse_rule("IP-CIDR6,2001:db8:1::/48").unwrap(),
            parse_rule("IP-CIDR6,2001:db9::/32").unwrap(),
        ];

        let result = deduplicate_category_rules(rules);
        assert_eq!(
            result
                .iter()
                .filter(|rule| matches!(rule.rule_type, RuleType::IpCidr(_)))
                .count(),
            2
        );
        assert_eq!(
            result
                .iter()
                .filter(|rule| matches!(rule.rule_type, RuleType::IpCidr6(_)))
                .count(),
            2
        );
        assert!(
            result
                .iter()
                .any(|rule| rule.original_line == "IP-CIDR,10.0.0.0/8")
        );
        assert!(
            result
                .iter()
                .any(|rule| rule.original_line == "IP-CIDR6,2001:db8::/32")
        );
        assert!(
            result
                .iter()
                .any(|rule| rule.original_line == "IP-CIDR,192.168.0.0/16")
        );
        assert!(
            result
                .iter()
                .any(|rule| rule.original_line == "IP-CIDR6,2001:db9::/32")
        );
    }

    #[test]
    fn test_domain_keyword_coverage() {
        let keywords: HashSet<String> = vec!["test".to_string()].into_iter().collect();
        let suffix = "test.com";

        assert!(keywords.iter().any(|kw| suffix.contains(kw)));
    }

    #[test]
    fn test_parse_rule() {
        let rule = parse_rule("DOMAIN,example.com").unwrap();
        assert!(matches!(rule.rule_type, RuleType::Domain(_)));

        let rule = parse_rule("DOMAIN-SUFFIX,example.com").unwrap();
        assert!(matches!(rule.rule_type, RuleType::DomainSuffix(_)));

        let rule = parse_rule("IP-CIDR,10.0.0.0/8").unwrap();
        assert!(matches!(rule.rule_type, RuleType::IpCidr(_)));
    }

    #[test]
    fn test_deduplicate_category_rules_basic_coverage() {
        let rules = vec![
            parse_rule("DOMAIN-KEYWORD,test").unwrap(),
            parse_rule("DOMAIN-SUFFIX,test.com").unwrap(),
            parse_rule("DOMAIN,a.test.com").unwrap(),
            parse_rule("IP-CIDR,10.0.0.0/8").unwrap(),
            parse_rule("IP-CIDR,10.0.0.0/24").unwrap(),
        ];

        let deduped = deduplicate_category_rules(rules);

        assert!(
            deduped
                .iter()
                .any(|r| matches!(r.rule_type, RuleType::DomainKeyword(_)))
        );
        assert!(
            !deduped
                .iter()
                .any(|r| matches!(r.rule_type, RuleType::DomainSuffix(_)))
        );
        assert!(
            !deduped
                .iter()
                .any(|r| matches!(r.rule_type, RuleType::Domain(_)))
        );

        let ipv4_count = deduped
            .iter()
            .filter(|r| matches!(r.rule_type, RuleType::IpCidr(_)))
            .count();
        assert_eq!(ipv4_count, 1);
    }

    #[test]
    fn test_run_processes_categories_independently() {
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let base_path = std::env::temp_dir().join(format!("seshat-dedup-{nonce}"));
        let first_category = base_path.join("First");
        let second_category = base_path.join("Second");
        std::fs::create_dir_all(&first_category).unwrap();
        std::fs::create_dir_all(&second_category).unwrap();
        std::fs::write(
            first_category.join("rules.list"),
            "DOMAIN-SUFFIX,example.com\nDOMAIN,a.example.com\n",
        )
        .unwrap();
        std::fs::write(second_category.join("rules.list"), "DOMAIN,a.example.com\n").unwrap();

        run(&base_path).unwrap();

        assert_eq!(
            std::fs::read_to_string(base_path.join("First.list")).unwrap(),
            "DOMAIN-SUFFIX,example.com\n"
        );
        assert_eq!(
            std::fs::read_to_string(base_path.join("Second.list")).unwrap(),
            "DOMAIN,a.example.com\n"
        );
        std::fs::remove_dir_all(base_path).unwrap();
    }

    #[test]
    fn test_parse_rule_skips_comments_and_blank_lines() {
        assert!(parse_rule("# comment").is_none());
        assert!(parse_rule("   ").is_none());
    }
}
