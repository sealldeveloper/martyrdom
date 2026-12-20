//! Pure-Rust bounded parser for Windows IIS `applicationHost.config` XML files.

use std::sync::atomic::{AtomicBool, Ordering};

use crate::PluginError;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IisBinding {
    pub protocol: String,
    pub binding_information: String,
    pub ssl_flags: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IisVirtualDir {
    pub app_path: String,
    pub app_pool: Option<String>,
    pub path: String,
    pub physical_path: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IisSiteRecord {
    pub name: String,
    pub id: Option<String>,
    pub server_auto_start: Option<String>,
    pub bindings: Vec<IisBinding>,
    pub virtual_directories: Vec<IisVirtualDir>,
    pub line_start: u64,
    pub line_end: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IisAppPoolRecord {
    pub name: String,
    pub managed_runtime_version: Option<String>,
    pub managed_pipeline_mode: Option<String>,
    pub auto_start: Option<String>,
    pub identity_type: Option<String>,
    pub user_name: Option<String>,
    pub line_start: u64,
    pub line_end: u64,
}

#[derive(Debug, Default)]
pub struct IisParseResult {
    pub sites: Vec<IisSiteRecord>,
    pub app_pools: Vec<IisAppPoolRecord>,
    pub warnings: u64,
    pub truncated: bool,
}

#[derive(Debug)]
struct XmlTag {
    name: String,
    attrs: Vec<(String, String)>,
    is_close: bool,
    is_self_closing: bool,
    line: u64,
}

impl XmlTag {
    fn attr(&self, key: &str) -> Option<&str> {
        self.attrs
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(key))
            .map(|(_, v)| v.as_str())
    }
}

fn unescape_xml(s: &str) -> String {
    if !s.contains('&') {
        return s.to_owned();
    }
    s.replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
}

fn tokenize_xml_tags(text: &str, cancelled: &AtomicBool) -> Result<Vec<XmlTag>, PluginError> {
    let bytes = text.as_bytes();
    let mut tags = Vec::new();
    let mut i = 0usize;
    let mut line: u64 = 1;
    let mut iter_count = 0usize;

    while i < bytes.len() {
        iter_count += 1;
        if iter_count % 4096 == 0 && cancelled.load(Ordering::Relaxed) {
            return Err(PluginError::Cancelled);
        }

        if bytes[i] == b'\n' {
            line += 1;
            i += 1;
            continue;
        }
        if bytes[i] != b'<' {
            i += 1;
            continue;
        }

        // Skip XML comments `<!-- ... -->`
        if text[i..].starts_with("<!--") {
            if let Some(end_rel) = text[i + 4..].find("-->") {
                line += text[i..i + 4 + end_rel].bytes().filter(|b| *b == b'\n').count() as u64;
                i += 4 + end_rel + 3;
                continue;
            } else {
                break;
            }
        }
        // Skip processing instructions `<? ... ?>` and declarations `<! ... >`
        if text[i..].starts_with("<?") {
            if let Some(end_rel) = text[i + 2..].find("?>") {
                line += text[i..i + 2 + end_rel].bytes().filter(|b| *b == b'\n').count() as u64;
                i += 2 + end_rel + 2;
                continue;
            } else {
                break;
            }
        }
        if text[i..].starts_with("<!") {
            if let Some(end_rel) = text[i + 2..].find('>') {
                line += text[i..i + 2 + end_rel].bytes().filter(|b| *b == b'\n').count() as u64;
                i += 2 + end_rel + 1;
                continue;
            } else {
                break;
            }
        }

        let tag_line = line;
        i += 1; // skip '<'
        let mut in_quote: Option<u8> = None;
        let start = i;
        while i < bytes.len() {
            let b = bytes[i];
            if b == b'\n' {
                line += 1;
            }
            if let Some(q) = in_quote {
                if b == q {
                    in_quote = None;
                }
            } else if b == b'"' || b == b'\'' {
                in_quote = Some(b);
            } else if b == b'>' {
                break;
            }
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let raw_inner = &text[start..i];
        i += 1; // skip '>'

        let trimmed = raw_inner.trim();
        if trimmed.is_empty() {
            continue;
        }
        let (is_close, body) = if let Some(rest) = trimmed.strip_prefix('/') {
            (true, rest.trim())
        } else {
            (false, trimmed)
        };
        let (is_self_closing, body) = if !is_close && body.ends_with('/') {
            (true, body[..body.len() - 1].trim_end())
        } else {
            (false, body)
        };

        let name_end = body
            .find(|c: char| c.is_ascii_whitespace())
            .unwrap_or(body.len());
        let name = body[..name_end].to_owned();
        if name.is_empty() {
            continue;
        }

        let attrs = if is_close || name_end >= body.len() {
            Vec::new()
        } else {
            parse_xml_attrs(&body[name_end..])
        };

        tags.push(XmlTag {
            name,
            attrs,
            is_close,
            is_self_closing,
            line: tag_line,
        });
    }

    Ok(tags)
}

fn parse_xml_attrs(mut s: &str) -> Vec<(String, String)> {
    let mut attrs = Vec::new();
    while !s.is_empty() {
        s = s.trim_start();
        if s.is_empty() {
            break;
        }
        let Some(eq_idx) = s.find('=') else {
            break;
        };
        let key = s[..eq_idx].trim();
        let after_eq = s[eq_idx + 1..].trim_start();
        let Some(quote) = after_eq.chars().next().filter(|c| *c == '"' || *c == '\'') else {
            break;
        };
        let rest = &after_eq[1..];
        let Some(end_q) = rest.find(quote) else {
            break;
        };
        let val = unescape_xml(&rest[..end_q]);
        if !key.is_empty() {
            attrs.push((key.to_owned(), val));
        }
        s = &rest[end_q + 1..];
    }
    attrs
}

/// Parse IIS `applicationHost.config` for `<site>`, `<binding>`, `<virtualDirectory>`,
/// and `<applicationPools>` / `<applicationPool>` entries.
pub fn parse_iis_config(
    text: &str,
    max_records: usize,
    cancelled: &AtomicBool,
) -> Result<IisParseResult, PluginError> {
    let tags = tokenize_xml_tags(text, cancelled)?;
    let mut result = IisParseResult::default();
    let mut total_emitted = 0usize;

    let mut in_app_pools = false;
    let mut current_pool: Option<IisAppPoolRecord> = None;

    let mut current_site: Option<IisSiteRecord> = None;
    let mut current_app_path: String = "/".into();
    let mut current_app_pool: Option<String> = None;

    for tag in tags {
        let name_lower = tag.name.to_ascii_lowercase();

        if name_lower == "applicationpools" {
            in_app_pools = !tag.is_close;
            continue;
        }

        // Application pools: `<applicationPools><add name="..." ...><processModel .../></add></applicationPools>`
        // or standalone `<applicationPool name="..." .../>`
        if (in_app_pools && name_lower == "add") || name_lower == "applicationpool" {
            if !tag.is_close {
                if let Some(name) = tag.attr("name") {
                    let pool = IisAppPoolRecord {
                        name: name.to_owned(),
                        managed_runtime_version: tag
                            .attr("managedRuntimeVersion")
                            .map(str::to_owned),
                        managed_pipeline_mode: tag.attr("managedPipelineMode").map(str::to_owned),
                        auto_start: tag.attr("autoStart").map(str::to_owned),
                        identity_type: tag.attr("identityType").map(str::to_owned),
                        user_name: tag.attr("userName").map(str::to_owned),
                        line_start: tag.line,
                        line_end: tag.line,
                    };
                    if tag.is_self_closing {
                        if total_emitted >= max_records {
                            result.truncated = true;
                            break;
                        }
                        result.app_pools.push(pool);
                        total_emitted += 1;
                    } else {
                        current_pool = Some(pool);
                    }
                }
            } else if let Some(mut pool) = current_pool.take() {
                pool.line_end = tag.line;
                if total_emitted >= max_records {
                    result.truncated = true;
                    break;
                }
                result.app_pools.push(pool);
                total_emitted += 1;
            }
            continue;
        }

        if name_lower == "processmodel" && !tag.is_close {
            if let Some(pool) = current_pool.as_mut() {
                if let Some(id_type) = tag.attr("identityType") {
                    pool.identity_type = Some(id_type.to_owned());
                }
                if let Some(user) = tag.attr("userName") {
                    pool.user_name = Some(user.to_owned());
                }
            }
            continue;
        }

        // Sites: `<site name="..." id="..."> ... </site>`
        if name_lower == "site" {
            if !tag.is_close {
                if let Some(name) = tag.attr("name") {
                    let site = IisSiteRecord {
                        name: name.to_owned(),
                        id: tag.attr("id").map(str::to_owned),
                        server_auto_start: tag.attr("serverAutoStart").map(str::to_owned),
                        bindings: Vec::new(),
                        virtual_directories: Vec::new(),
                        line_start: tag.line,
                        line_end: tag.line,
                    };
                    if tag.is_self_closing {
                        if total_emitted >= max_records {
                            result.truncated = true;
                            break;
                        }
                        result.sites.push(site);
                        total_emitted += 1;
                    } else {
                        current_site = Some(site);
                        current_app_path = "/".into();
                        current_app_pool = None;
                    }
                }
            } else if let Some(mut site) = current_site.take() {
                site.line_end = tag.line;
                if total_emitted >= max_records {
                    result.truncated = true;
                    break;
                }
                result.sites.push(site);
                total_emitted += 1;
            }
            continue;
        }

        if let Some(site) = current_site.as_mut() {
            match name_lower.as_str() {
                "application" => {
                    if !tag.is_close {
                        current_app_path = tag.attr("path").unwrap_or("/").to_owned();
                        current_app_pool = tag.attr("applicationPool").map(str::to_owned);
                    } else {
                        current_app_path = "/".into();
                        current_app_pool = None;
                    }
                }
                "virtualdirectory" if !tag.is_close => {
                    let path = tag.attr("path").unwrap_or("/").to_owned();
                    let physical_path = tag.attr("physicalPath").unwrap_or("").to_owned();
                    if !physical_path.is_empty() {
                        site.virtual_directories.push(IisVirtualDir {
                            app_path: current_app_path.clone(),
                            app_pool: current_app_pool.clone(),
                            path,
                            physical_path,
                        });
                    }
                }
                "binding" if !tag.is_close => {
                    let protocol = tag.attr("protocol").unwrap_or("").to_owned();
                    let binding_information =
                        tag.attr("bindingInformation").unwrap_or("").to_owned();
                    if !protocol.is_empty() || !binding_information.is_empty() {
                        site.bindings.push(IisBinding {
                            protocol,
                            binding_information,
                            ssl_flags: tag.attr("sslFlags").map(str::to_owned),
                        });
                    }
                }
                _ => {}
            }
        }
    }

    if let Some(pool) = current_pool.take() {
        if total_emitted < max_records {
            result.app_pools.push(pool);
            total_emitted += 1;
        } else {
            result.truncated = true;
        }
    }
    if let Some(site) = current_site.take() {
        if total_emitted < max_records {
            result.sites.push(site);
        } else {
            result.truncated = true;
        }
    }

    Ok(result)
}
