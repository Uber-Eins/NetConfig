use crate::AppResult;
use ipnet::IpNet;
use serde::Deserialize;
use std::borrow::Cow;

#[derive(Debug, Deserialize)]
#[serde(untagged, deny_unknown_fields)]
pub(crate) enum Source {
    Url(String),
    Typed { url: String, format: Format },
}

impl Source {
    pub(crate) fn parts(&self) -> (&str, Format) {
        match self {
            Self::Url(url) => (url, Format::Ruleset),
            Self::Typed { url, format } => (url, *format),
        }
    }
}

#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum Format {
    Ruleset,
    QuantumultX,
    ClashClassical,
    ClashDomain,
    ClashIpcidr,
    SurgeDomainSet,
    Domain,
    DomainSuffix,
}

#[derive(Deserialize)]
struct Provider {
    payload: Vec<String>,
}

impl Format {
    pub(crate) fn convert(self, bytes: &[u8]) -> AppResult<Cow<'_, str>> {
        let text = std::str::from_utf8(bytes)
            .map_err(|error| format!("不是 UTF-8: {error}"))?
            .trim_start_matches('\u{feff}');
        if matches!(self, Self::Ruleset) {
            return Ok(Cow::Borrowed(text));
        }
        let mut out = String::with_capacity(text.len());
        let mut append = |(index, raw): (usize, &str)| -> AppResult<()> {
            let line = raw.trim();
            if line.is_empty() || line.starts_with(['#', ';']) || line.starts_with("//") {
                return Ok(());
            }
            let rule = self
                .rule(line)
                .map_err(|e| format!("{self:?} 第 {} 项: {e}", index + 1))?;
            out.push_str(&rule);
            out.push('\n');
            Ok(())
        };
        match self {
            Self::ClashClassical | Self::ClashDomain | Self::ClashIpcidr => {
                let provider: Provider = serde_yaml_ng::from_str(text)
                    .map_err(|error| format!("解析 YAML payload 失败: {error}"))?;
                provider
                    .payload
                    .iter()
                    .map(String::as_str)
                    .enumerate()
                    .try_for_each(append)?;
            }
            _ => text.lines().enumerate().try_for_each(&mut append)?,
        }
        if out.is_empty() {
            return Err(format!("{self:?} 没有可用规则"));
        }
        Ok(Cow::Owned(out))
    }

    fn rule(self, line: &str) -> AppResult<String> {
        if line.chars().any(char::is_control) {
            return Err("规则中含有控制字符".into());
        }
        match self {
            Self::QuantumultX => quantumult(line),
            Self::ClashClassical => {
                let (kind, rest) = line.split_once(',').ok_or("需要 classical 规则")?;
                if kind.trim().is_empty() || rest.trim().is_empty() {
                    return Err("规则类型或内容为空".into());
                }
                Ok(format!(
                    "{},{}",
                    kind.trim().to_ascii_uppercase(),
                    rest.trim()
                ))
            }
            Self::ClashIpcidr => cidr(line),
            Self::ClashDomain => {
                if let Some(name) = line.strip_prefix("+.") {
                    domain(name, true)
                } else if let Some(name) = line.strip_prefix('.') {
                    // Mihomo 的前导点不匹配根域名，与 Surge 的前导点不同。
                    domain(name, false)?;
                    Ok(format!(r"DOMAIN-REGEX,^.+\.{}$", name.replace('.', r"\.")))
                } else if line.contains('*') {
                    let mut labels = Vec::new();
                    for label in line.split('.') {
                        if label == "*" {
                            labels.push("[^.]+");
                        } else {
                            domain(label, false)?;
                            labels.push(label);
                        }
                    }
                    Ok(format!(r"DOMAIN-REGEX,^{}$", labels.join(r"\.")))
                } else {
                    domain(line, false)
                }
            }
            Self::SurgeDomainSet => domain(
                line.strip_prefix('.').unwrap_or(line),
                line.starts_with('.'),
            ),
            Self::Domain => domain(line, false),
            Self::DomainSuffix => domain(line, true),
            Self::Ruleset => unreachable!(),
        }
    }
}

fn domain(name: &str, suffix: bool) -> AppResult<String> {
    if name.split('.').any(str::is_empty)
        || !name
            .chars()
            .all(|c| c.is_alphanumeric() || matches!(c, '.' | '-' | '_'))
    {
        return Err(format!("无效域名: {name}"));
    }
    let kind = if suffix { "DOMAIN-SUFFIX" } else { "DOMAIN" };
    Ok(format!("{kind},{}", name.to_ascii_lowercase()))
}

fn cidr(value: &str) -> AppResult<String> {
    let network = value
        .parse::<IpNet>()
        .map_err(|_| format!("无效 CIDR: {value}"))?;
    let kind = if matches!(network, IpNet::V4(_)) {
        "IP-CIDR"
    } else {
        "IP-CIDR6"
    };
    Ok(format!("{kind},{}", network.trunc()))
}

fn quantumult(line: &str) -> AppResult<String> {
    let mut fields = line.split(',').map(str::trim);
    let kind = fields.next().unwrap_or_default().to_ascii_lowercase();
    let value = fields
        .next()
        .filter(|s| !s.is_empty())
        .ok_or("缺少匹配值")?;
    // 仅导入匹配条件，策略和接口选项由订阅方决定。
    match kind.as_str() {
        "host" => domain(value, false),
        "host-suffix" => domain(value, true),
        "host-keyword" => Ok(format!("DOMAIN-KEYWORD,{value}")),
        "host-wildcard" => Ok(format!("DOMAIN-WILDCARD,{value}")),
        "ip-cidr" | "ip6-cidr" => {
            let mut rule = cidr(value)?;
            if fields.any(|s| s.eq_ignore_ascii_case("no-resolve")) {
                rule.push_str(",no-resolve");
            }
            Ok(rule)
        }
        "ip-asn" => Ok(format!("IP-ASN,{value}")),
        "geoip" => Ok(format!("GEOIP,{value}")),
        "user-agent" => Ok(format!("USER-AGENT,{value}")),
        _ => Err(format!("不支持的 Quantumult X 规则: {kind}")),
    }
}
