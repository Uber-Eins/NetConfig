use crate::AppResult;
use ipnet::IpNet;
use rayon::prelude::*;
use std::fs::File;
use std::io::{BufWriter, Write};
use std::path::Path;

const MRS_MAGIC: [u8; 4] = [b'M', b'R', b'S', 1];
const DOMAIN_BEHAVIOR: u8 = 0;
const IPCIDR_BEHAVIOR: u8 = 1;
const SET_VERSION: u8 = 1;

#[derive(Default)]
struct DomainSet {
    leaves: Vec<u64>,
    label_bits: Vec<u64>,
    labels: Vec<u8>,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
enum IpFamily {
    V4,
    V6,
}

#[derive(Clone, Copy, Debug)]
struct IpRange {
    family: IpFamily,
    from: u128,
    to: u128,
}

pub(crate) fn write_domain_rules(rules: &[String], path: &Path) -> AppResult<()> {
    if rules.is_empty() {
        return Err(format!("无法生成空的 MRS 规则集: {}", path.display()));
    }

    let mut keys = Vec::with_capacity(rules.len() * 2);
    for rule in rules {
        insert_domain(&mut keys, rule)?;
    }
    keys.par_sort_unstable();
    keys.dedup();
    let domain_set = DomainSet::from_sorted_keys(&keys);
    write_mrs(path, DOMAIN_BEHAVIOR, rules.len(), |writer| {
        domain_set.write_to(writer)
    })
}

pub(crate) fn write_ipcidr_rules(rules: &[String], path: &Path) -> AppResult<()> {
    if rules.is_empty() {
        return Err(format!("无法生成空的 MRS 规则集: {}", path.display()));
    }

    let mut ranges = Vec::with_capacity(rules.len());
    for rule in rules {
        ranges.push(parse_ip_range(rule)?);
    }
    let ranges = merge_ip_ranges(ranges);

    write_mrs(path, IPCIDR_BEHAVIOR, rules.len(), |writer| {
        writer.write_all(&[SET_VERSION])?;
        write_i64(writer, ranges.len() as i64)?;
        for range in ranges {
            writer.write_all(&range.lower_bound_bytes())?;
            writer.write_all(&range.upper_bound_bytes())?;
        }
        Ok(())
    })
}

fn write_mrs(
    path: &Path,
    behavior: u8,
    rule_count: usize,
    write_body: impl FnOnce(&mut dyn Write) -> std::io::Result<()>,
) -> AppResult<()> {
    let file =
        File::create(path).map_err(|error| format!("创建 MRS 失败 {:?}: {}", path, error))?;
    let writer = BufWriter::new(file);
    let mut encoder = zstd::stream::write::Encoder::new(writer, 0)
        .map_err(|error| format!("创建 MRS 压缩流失败 {:?}: {}", path, error))?;

    encoder
        .write_all(&MRS_MAGIC)
        .and_then(|_| encoder.write_all(&[behavior]))
        .and_then(|_| write_i64(&mut encoder, rule_count as i64))
        .and_then(|_| write_i64(&mut encoder, 0))
        .and_then(|_| write_body(&mut encoder))
        .map_err(|error| format!("写入 MRS 失败 {:?}: {}", path, error))?;

    let mut writer = encoder
        .finish()
        .map_err(|error| format!("完成 MRS 压缩失败 {:?}: {}", path, error))?;
    writer
        .flush()
        .map_err(|error| format!("刷新 MRS 失败 {:?}: {}", path, error))?;

    Ok(())
}

fn insert_domain(keys: &mut Vec<String>, domain: &str) -> AppResult<()> {
    if domain.is_empty()
        || domain.ends_with('.')
        || domain.starts_with(char::is_whitespace)
        || domain.ends_with(char::is_whitespace)
        || domain.contains('/')
        || domain.contains("..")
        || domain == "+"
    {
        return Err(format!("无法转换为 behavior=domain 的无效域名: {domain}"));
    }

    let reversed: String = domain.to_lowercase().chars().rev().collect();
    if let Some(base) = reversed.strip_suffix(".+") {
        keys.push(base.to_owned());
    }
    keys.push(reversed);
    Ok(())
}

fn parse_ip_range(cidr: &str) -> AppResult<IpRange> {
    let network = cidr
        .parse::<IpNet>()
        .map_err(|error| format!("无法转换为 behavior=ipcidr 的无效网段 {cidr}: {error}"))?;

    Ok(match network {
        IpNet::V4(network) => IpRange {
            family: IpFamily::V4,
            from: u32::from(network.network()) as u128,
            to: u32::from(network.broadcast()) as u128,
        },
        IpNet::V6(network) => IpRange {
            family: IpFamily::V6,
            from: u128::from(network.network()),
            to: u128::from(network.broadcast()),
        },
    })
}

fn merge_ip_ranges(mut ranges: Vec<IpRange>) -> Vec<IpRange> {
    ranges.sort_unstable_by(|left, right| {
        left.family
            .cmp(&right.family)
            .then_with(|| left.from.cmp(&right.from))
            .then_with(|| right.to.cmp(&left.to))
    });

    let mut merged: Vec<IpRange> = Vec::with_capacity(ranges.len());
    for range in ranges {
        if let Some(previous) = merged.last_mut()
            && previous.family == range.family
            && (range.from <= previous.to || previous.to.checked_add(1) == Some(range.from))
        {
            previous.to = previous.to.max(range.to);
        } else {
            merged.push(range);
        }
    }
    merged
}

impl IpRange {
    fn lower_bound_bytes(self) -> [u8; 16] {
        self.address_bytes(self.from)
    }

    fn upper_bound_bytes(self) -> [u8; 16] {
        self.address_bytes(self.to)
    }

    fn address_bytes(self, address: u128) -> [u8; 16] {
        match self.family {
            IpFamily::V4 => {
                let mut bytes = [0; 16];
                bytes[10] = 0xff;
                bytes[11] = 0xff;
                bytes[12..].copy_from_slice(&(address as u32).to_be_bytes());
                bytes
            }
            IpFamily::V6 => address.to_be_bytes(),
        }
    }
}

impl DomainSet {
    // 同一前缀的键在排序后连续。逐层输出 LOUDS，只保存当前层和下一层的区间。
    fn from_sorted_keys(keys: &[String]) -> Self {
        let mut domain_set = Self::default();
        let mut level = vec![keys];
        let mut next = Vec::new();
        let mut index = 0;
        let mut depth = 0;
        while !level.is_empty() {
            for mut group in level.drain(..) {
                if group[0].len() == depth {
                    set_bit(&mut domain_set.leaves, index);
                    group = &group[1..];
                }
                for child in group.chunk_by(|a, b| a.as_bytes()[depth] == b.as_bytes()[depth]) {
                    domain_set.labels.push(child[0].as_bytes()[depth]);
                    next.push(child);
                }
                set_bit(&mut domain_set.label_bits, index + domain_set.labels.len());
                index += 1;
            }
            std::mem::swap(&mut level, &mut next);
            depth += 1;
        }

        domain_set
    }

    fn write_to<W: Write + ?Sized>(&self, writer: &mut W) -> std::io::Result<()> {
        writer.write_all(&[SET_VERSION])?;

        write_i64(writer, self.leaves.len() as i64)?;
        for value in &self.leaves {
            writer.write_all(&value.to_be_bytes())?;
        }

        write_i64(writer, self.label_bits.len() as i64)?;
        for value in &self.label_bits {
            writer.write_all(&value.to_be_bytes())?;
        }

        write_i64(writer, self.labels.len() as i64)?;
        writer.write_all(&self.labels)
    }
}

fn set_bit(bitmap: &mut Vec<u64>, index: usize) {
    while index / 64 >= bitmap.len() {
        bitmap.push(0);
    }
    bitmap[index / 64] |= 1_u64 << (index % 64);
}

fn write_i64<W: Write + ?Sized>(writer: &mut W, value: i64) -> std::io::Result<()> {
    writer.write_all(&value.to_be_bytes())
}
