use std::collections::{BTreeMap, HashMap};
use std::num::NonZeroU16;
use std::path::PathBuf;
use std::str::FromStr;
use zerocopy::{AsBytes, FromBytes, FromZeroes};

#[derive(Debug, Default, FromBytes, FromZeroes, AsBytes, PartialEq, Eq)]
#[repr(transparent)]
pub struct MacAddr(pub [u8; 6]);

fn ox_char_to_byte(b: u8) -> Result<u8, String> {
    if b.is_ascii_digit() {
        return Ok(b - b'0');
    }
    if (b'a'..=b'f').contains(&b) {
        return Ok(b - b'a' + 10);
    }
    if (b'A'..=b'F').contains(&b) {
        return Ok(b - b'A' + 10);
    }

    Err("Failed to parse MAC.".to_owned())
}

impl FromStr for MacAddr {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let maybe_bytes: Vec<&str> = s.split(':').collect();
        if maybe_bytes.len() != 6 {
            return Err(format!("Failed to parse MAC: {s}."));
        }

        let mut mac = [0_u8; 6];
        for idx in 0..6 {
            let maybe_byte = maybe_bytes[idx].as_bytes();
            if maybe_byte.len() != 2 {
                return Err(format!("Failed to parse MAC: {s}."));
            }

            let b0 = ox_char_to_byte(maybe_byte[0])?;
            let b1 = ox_char_to_byte(maybe_byte[1])?;
            mac[idx] = (b0 << 4) + b1;
        }

        Ok(MacAddr(mac))
    }
}

#[derive(Debug)]
pub struct NetParam {
    pub mac: MacAddr,
    pub mtu: u16,
    pub queue_pairs: Option<NonZeroU16>,
    pub if_name: Option<String>,
}

#[derive(Debug, Clone)]
pub struct VhostUserFsParam {
    pub socket: String,
    pub tag: Option<String>,
    pub num_queues: Option<u16>,
}

#[derive(Debug, Clone)]
pub struct VhostUserNetParam {
    pub socket: String,
    pub mac: String,
    pub mtu: Option<u16>,
    pub num_queues: Option<u16>,
    pub offload_tso: Option<bool>,
    pub offload_ufo: Option<bool>,
    pub offload_csum: Option<bool>,
}

#[derive(Debug)]
pub struct Config {
    pub kernel: Option<PathBuf>,
    pub pvh: Option<PathBuf>,
    pub cmd_line: Option<String>,
    pub initramfs: Option<PathBuf>,
    pub num_cpus: u32,
    pub log_file: PathBuf,
    pub log_level: log::LevelFilter,
    pub mem_size: usize,
    pub iommu: bool,
    pub serial: bool,
    pub pci: Vec<u16>,
    pub net: BTreeMap<String, NetParam>,
    pub blk: Vec<PathBuf>,
    pub vhost_user_fs: HashMap<String, VhostUserFsParam>,
    pub vhost_user_net: HashMap<String, VhostUserNetParam>,
}

/// Parse `[domain:]bus:dev.func` (e.g. `"00:03.0"` or `"0000:00:03.0"`) into `u16` BDF.
pub fn parse_pci_bdf(raw: &str) -> Result<u16, String> {
    let s = raw.trim();
    let bdf_part = match s.rsplit_once(':') {
        Some((prefix, dev_fn)) => {
            let bus_str = match prefix.rsplit_once(':') {
                Some((dom_str, b_str)) => {
                    let dom = u16::from_str_radix(dom_str, 16)
                        .map_err(|_| format!("invalid PCI domain in '{s}'"))?;
                    if dom != 0 {
                        return Err(format!("only PCI domain 0000 is supported, got '{s}'"));
                    }
                    b_str
                }
                None => prefix,
            };
            let bus = u8::from_str_radix(bus_str, 16)
                .map_err(|_| format!("invalid PCI bus in '{s}'"))?;
            let (dev_str, fn_str) = dev_fn
                .split_once('.')
                .ok_or_else(|| format!("expected 'bus:dev.func' in '{s}'"))?;
            let dev = u8::from_str_radix(dev_str, 16)
                .map_err(|_| format!("invalid PCI device in '{s}'"))?;
            let func = u8::from_str_radix(fn_str, 16)
                .map_err(|_| format!("invalid PCI function in '{s}'"))?;
            if dev >= 32 || func >= 8 {
                return Err(format!("PCI dev/func out of range in '{s}'"));
            }
            ((bus as u16) << 8) | ((dev as u16) << 3) | (func as u16)
        }
        None => return Err(format!("expected '[domain:]bus:dev.func', got '{s}'")),
    };
    Ok(bdf_part)
}

fn parse_bdf_array(val: &str) -> Result<Vec<u16>, String> {
    let paths = parse_string_array(val)?;
    let mut out = Vec::with_capacity(paths.len());
    for p in paths {
        let s = p
            .to_str()
            .ok_or_else(|| format!("non-UTF8 PCI BDF '{p:?}'"))?;
        out.push(parse_pci_bdf(s)?);
    }
    Ok(out)
}

fn strip_comment(line: &str) -> &str {
    let mut in_quotes = false;
    let bytes = line.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' if in_quotes => {
                i += 2;
                continue;
            }
            b'"' => in_quotes = !in_quotes,
            b'#' if !in_quotes => return &line[..i],
            _ => {}
        }
        i += 1;
    }
    line
}

fn parse_string(val: &str) -> Result<String, String> {
    let val = val.trim();
    if val.len() >= 2 && val.starts_with('"') && val.ends_with('"') {
        Ok(val[1..val.len() - 1].to_owned())
    } else if val.len() >= 2 && val.starts_with('\'') && val.ends_with('\'') {
        Ok(val[1..val.len() - 1].to_owned())
    } else {
        Err(format!("expected quoted string, got '{val}'"))
    }
}

fn parse_string_array(val: &str) -> Result<Vec<PathBuf>, String> {
    let val = val.trim();
    if !val.starts_with('[') || !val.ends_with(']') {
        return Err(format!("expected array [...], got '{val}'"));
    }
    let inner = val[1..val.len() - 1].trim();
    if inner.is_empty() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    for item in inner.split(',') {
        let item = item.trim();
        if item.is_empty() {
            continue;
        }
        out.push(PathBuf::from(parse_string(item)?));
    }
    Ok(out)
}

fn parse_bytes(s: &str) -> Result<usize, String> {
    let s = parse_string(s)?;
    if let Some(num) = s.strip_suffix('M') {
        let value: usize = num.parse().map_err(|e| format!("invalid mem_size '{s}': {e}"))?;
        Ok(value << 20)
    } else if let Some(num) = s.strip_suffix('G') {
        let value: usize = num.parse().map_err(|e| format!("invalid mem_size '{s}': {e}"))?;
        Ok(value << 30)
    } else {
        Err(format!("invalid size format '{s}'"))
    }
}

#[derive(Default)]
struct PartialNetParam {
    mac: Option<MacAddr>,
    mtu: Option<u16>,
    queue_pairs: Option<NonZeroU16>,
    if_name: Option<String>,
}

#[derive(Default)]
struct PartialVhostUserFsParam {
    socket: Option<String>,
    tag: Option<String>,
    num_queues: Option<u16>,
}

#[derive(Default)]
struct PartialVhostUserNetParam {
    socket: Option<String>,
    mac: Option<String>,
    mtu: Option<u16>,
    num_queues: Option<u16>,
    offload_tso: Option<bool>,
    offload_ufo: Option<bool>,
    offload_csum: Option<bool>,
}

fn parse_bool(val: &str, line_no: usize, name: &str) -> Result<bool, String> {
    match val {
        "true" => Ok(true),
        "false" => Ok(false),
        _ => Err(format!(
            "line {line_no}: expected boolean for {name}, got '{val}'"
        )),
    }
}

pub fn parse_config(toml_fname: &str) -> Result<Config, Box<dyn std::error::Error>> {
    let toml_str = std::fs::read_to_string(toml_fname)?;

    let mut kernel: Option<PathBuf> = None;
    let mut pvh: Option<PathBuf> = None;
    let mut cmd_line: Option<String> = None;
    let mut initramfs: Option<PathBuf> = None;
    let mut num_cpus: Option<u32> = None;
    let mut log_file: Option<PathBuf> = None;
    let mut log_level: Option<log::LevelFilter> = None;
    let mut mem_size: Option<usize> = None;
    let mut iommu = false;
    let mut serial = true;
    let mut pci: Option<Vec<u16>> = None;
    let mut blk: Option<Vec<PathBuf>> = None;
    let mut net_partials: BTreeMap<String, PartialNetParam> = BTreeMap::new();
    let mut vhost_fs_partials: BTreeMap<String, PartialVhostUserFsParam> = BTreeMap::new();
    let mut vhost_net_partials: BTreeMap<String, PartialVhostUserNetParam> = BTreeMap::new();

    let mut current_section = String::new();

    for (line_idx, raw_line) in toml_str.lines().enumerate() {
        let line_no = line_idx + 1;
        let line = strip_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }

        if line.starts_with('[') && line.ends_with(']') {
            current_section = line[1..line.len() - 1].trim().to_owned();
            continue;
        }

        let Some((raw_key, raw_val)) = line.split_once('=') else {
            return Err(format!("line {line_no}: expected key = value, got '{line}'").into());
        };
        let key = raw_key.trim();
        let val = raw_val.trim();

        if current_section.is_empty() {
            match key {
                "kernel" => kernel = Some(PathBuf::from(parse_string(val)?)),
                "pvh" => pvh = Some(PathBuf::from(parse_string(val)?)),
                "cmd_line" => cmd_line = Some(parse_string(val)?),
                "initramfs" => initramfs = Some(PathBuf::from(parse_string(val)?)),
                "num_cpus" => {
                    num_cpus = Some(
                        val.parse()
                            .map_err(|e| format!("line {line_no}: invalid num_cpus: {e}"))?,
                    )
                }
                "log_file" => log_file = Some(PathBuf::from(parse_string(val)?)),
                "log_level" => {
                    let s = parse_string(val)?;
                    let lvl = log::LevelFilter::from_str(&s)
                        .map_err(|e| format!("line {line_no}: invalid log_level '{s}': {e:?}"))?;
                    log_level = Some(lvl);
                }
                "mem_size" => mem_size = Some(parse_bytes(val)?),
                "iommu" => iommu = parse_bool(val, line_no, "iommu")?,
                "serial" => serial = parse_bool(val, line_no, "serial")?,
                "pci" => pci = Some(parse_bdf_array(val)?),
                "blk" => blk = Some(parse_string_array(val)?),
                other => {
                    return Err(format!("line {line_no}: unknown config key '{other}'").into());
                }
            }
        } else if let Some(dev_name) = current_section.strip_prefix("vhost_user_fs.") {
            let entry = vhost_fs_partials
                .entry(dev_name.trim().to_owned())
                .or_default();
            match key {
                "socket" => entry.socket = Some(parse_string(val)?),
                "tag" => entry.tag = Some(parse_string(val)?),
                "num_queues" => {
                    let n: u16 = val
                        .parse()
                        .map_err(|e| format!("line {line_no}: invalid num_queues: {e}"))?;
                    if n == 0 {
                        return Err(
                            format!("line {line_no}: [vhost_user_fs.{dev_name}] num_queues must be > 0")
                                .into(),
                        );
                    }
                    entry.num_queues = Some(n);
                }
                other => {
                    return Err(format!(
                        "line {line_no}: unknown [vhost_user_fs.{dev_name}] key '{other}'"
                    )
                    .into());
                }
            }
        } else if current_section == "vhost_user_fs" {
            return Err(format!(
                "line {line_no}: unexpected key '{key}' under [vhost_user_fs]; use [vhost_user_fs.<dev>]"
            )
            .into());
        } else if let Some(dev_name) = current_section.strip_prefix("vhost_user_net.") {
            let entry = vhost_net_partials
                .entry(dev_name.trim().to_owned())
                .or_default();
            match key {
                "socket" => entry.socket = Some(parse_string(val)?),
                "mac" => entry.mac = Some(parse_string(val)?),
                "mtu" => {
                    entry.mtu = Some(
                        val.parse()
                            .map_err(|e| format!("line {line_no}: invalid mtu: {e}"))?,
                    );
                }
                "num_queues" => {
                    let n: u16 = val
                        .parse()
                        .map_err(|e| format!("line {line_no}: invalid num_queues: {e}"))?;
                    if n == 0 {
                        return Err(
                            format!("line {line_no}: [vhost_user_net.{dev_name}] num_queues must be > 0")
                                .into(),
                        );
                    }
                    entry.num_queues = Some(n);
                }
                "offload_tso" => entry.offload_tso = Some(parse_bool(val, line_no, "offload_tso")?),
                "offload_ufo" => entry.offload_ufo = Some(parse_bool(val, line_no, "offload_ufo")?),
                "offload_csum" => {
                    entry.offload_csum = Some(parse_bool(val, line_no, "offload_csum")?)
                }
                other => {
                    return Err(format!(
                        "line {line_no}: unknown [vhost_user_net.{dev_name}] key '{other}'"
                    )
                    .into());
                }
            }
        } else if current_section == "vhost_user_net" {
            return Err(format!(
                "line {line_no}: unexpected key '{key}' under [vhost_user_net]; use [vhost_user_net.<dev>]"
            )
            .into());
        } else if let Some(dev_name) = current_section.strip_prefix("net.") {
            let entry = net_partials.entry(dev_name.trim().to_owned()).or_default();
            match key {
                "mac" => {
                    let s = parse_string(val)?;
                    entry.mac = Some(MacAddr::from_str(&s)?);
                }
                "mtu" => {
                    entry.mtu = Some(
                        val.parse()
                            .map_err(|e| format!("line {line_no}: invalid mtu: {e}"))?,
                    );
                }
                "queue_pairs" => {
                    let n: u16 = val
                        .parse()
                        .map_err(|e| format!("line {line_no}: invalid queue_pairs: {e}"))?;
                    entry.queue_pairs = Some(
                        NonZeroU16::new(n)
                            .ok_or_else(|| format!("line {line_no}: queue_pairs must be > 0"))?,
                    );
                }
                "if_name" => entry.if_name = Some(parse_string(val)?),
                other => {
                    return Err(
                        format!("line {line_no}: unknown [net.{dev_name}] key '{other}'").into(),
                    );
                }
            }
        } else if current_section == "net" {
            return Err(
                format!("line {line_no}: unexpected key '{key}' under [net]; use [net.<dev>]")
                    .into(),
            );
        } else {
            return Err(
                format!("line {line_no}: unknown section '[{current_section}]'").into(),
            );
        }
    }

    let mut net = BTreeMap::new();
    for (name, p) in net_partials {
        net.insert(
            name.clone(),
            NetParam {
                mac: p.mac.ok_or_else(|| format!("missing mac in [net.{name}]"))?,
                mtu: p.mtu.ok_or_else(|| format!("missing mtu in [net.{name}]"))?,
                queue_pairs: p.queue_pairs,
                if_name: p.if_name,
            },
        );
    }

    let mut vhost_user_fs = HashMap::new();
    for (name, p) in vhost_fs_partials {
        vhost_user_fs.insert(
            name.clone(),
            VhostUserFsParam {
                socket: p
                    .socket
                    .ok_or_else(|| format!("missing socket in [vhost_user_fs.{name}]"))?,
                tag: p.tag,
                num_queues: p.num_queues,
            },
        );
    }

    let mut vhost_user_net = HashMap::new();
    for (name, p) in vhost_net_partials {
        vhost_user_net.insert(
            name.clone(),
            VhostUserNetParam {
                socket: p
                    .socket
                    .ok_or_else(|| format!("missing socket in [vhost_user_net.{name}]"))?,
                mac: p
                    .mac
                    .ok_or_else(|| format!("missing mac in [vhost_user_net.{name}]"))?,
                mtu: p.mtu,
                num_queues: p.num_queues,
                offload_tso: p.offload_tso,
                offload_ufo: p.offload_ufo,
                offload_csum: p.offload_csum,
            },
        );
    }

    Ok(Config {
        kernel,
        pvh,
        cmd_line,
        initramfs,
        num_cpus: num_cpus.ok_or("missing num_cpus in config")?,
        log_file: log_file.ok_or("missing log_file in config")?,
        log_level: log_level.ok_or("missing log_level in config")?,
        mem_size: mem_size.ok_or("missing mem_size in config")?,
        iommu,
        serial,
        pci: pci.unwrap_or_default(),
        net,
        blk: blk.unwrap_or_default(),
        vhost_user_fs,
        vhost_user_net,
    })
}
