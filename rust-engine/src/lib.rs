use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use wasm_bindgen::prelude::*;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct WasmParsedPackage {
    pub id: String,
    pub ecosystem: String,
    pub name: String,
    pub version: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub raw_version: Option<String>,
    pub scope: String,
    pub source_file: String,
    pub source_type: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resolved_from_property: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stage_name: Option<String>,
}

#[wasm_bindgen]
pub fn engine_version_wasm() -> String {
    format!("vulnlens-rust-wasm v{}", env!("CARGO_PKG_VERSION"))
}

/// Zero-allocation version normalizer returning a borrowed slice.
fn clean_version(raw: &str) -> &str {
    raw.trim()
        .trim_start_matches(|c: char| matches!(c, '^' | '~' | '>' | '<' | '=' | 'v' | 'V' | ' '))
        .trim()
}

/// Normalizes a version string consistently with `src/lib/semver.ts`.
fn normalize_version(raw: &str) -> String {
    let trimmed = clean_version(raw);
    let lower = trimmed.to_ascii_lowercase();
    for suffix in [".final", ".release", "-release"] {
        if lower.ends_with(suffix) {
            return trimmed[..trimmed.len() - suffix.len()].to_string();
        }
    }
    trimmed.to_string()
}

/// Fast Rust SemVer/ecosystem version comparator: returns -1, 0, or 1.
/// Matches `src/lib/semver.ts` including pre-release ordering (`2.0.0 > 2.0.0-beta1`).
#[wasm_bindgen]
pub fn compare_semver_wasm(a: &str, b: &str) -> i32 {
    let na = normalize_version(a);
    let nb = normalize_version(b);
    if na == nb {
        return 0;
    }

    let (a_main, a_pre) = match na.split_once('-') {
        Some((m, p)) => (m, Some(p)),
        None => (na.as_str(), None),
    };
    let (b_main, b_pre) = match nb.split_once('-') {
        Some((m, p)) => (m, Some(p)),
        None => (nb.as_str(), None),
    };

    let a_parts: Vec<&str> = a_main.split('.').collect();
    let b_parts: Vec<&str> = b_main.split('.').collect();
    let max_len = a_parts.len().max(b_parts.len());

    for i in 0..max_len {
        let sa = *a_parts.get(i).unwrap_or(&"0");
        let sb = *b_parts.get(i).unwrap_or(&"0");
        match (sa.parse::<u64>(), sb.parse::<u64>()) {
            (Ok(va), Ok(vb)) => {
                if va < vb {
                    return -1;
                }
                if va > vb {
                    return 1;
                }
            }
            _ => match sa.cmp(sb) {
                std::cmp::Ordering::Less => return -1,
                std::cmp::Ordering::Greater => return 1,
                std::cmp::Ordering::Equal => {}
            },
        }
    }

    // No pre-release > pre-release (e.g. 2.0.0 > 2.0.0-beta1)
    match (a_pre, b_pre) {
        (None, Some(_)) => 1,
        (Some(_), None) => -1,
        (Some(pa), Some(pb)) => match pa.cmp(pb) {
            std::cmp::Ordering::Less => -1,
            std::cmp::Ordering::Greater => 1,
            std::cmp::Ordering::Equal => 0,
        },
        (None, None) => 0,
    }
}

/// Zero-copy XML tag text extractor borrowing directly from `block`.
fn extract_tag_value<'a>(block: &'a str, tag: &str) -> Option<&'a str> {
    let open = format!("<{}>", tag);
    let close = format!("</{}>", tag);
    let start = block.find(&open)? + open.len();
    let tail = block.get(start..)?;
    let end = tail.find(&close)?;
    let val = tail.get(..end)?.trim();
    if val.is_empty() {
        None
    } else {
        Some(val)
    }
}

/// Parses Maven pom.xml resolving `<properties>` placeholders (`${...}`).
#[wasm_bindgen]
pub fn parse_pom_xml_wasm(content: &str, filename: &str) -> String {
    let mut properties: HashMap<&str, &str> = HashMap::new();

    const OPEN_PROPS: &str = "<properties>";
    const CLOSE_PROPS: &str = "</properties>";
    if let (Some(p_start), Some(p_end)) = (content.find(OPEN_PROPS), content.find(CLOSE_PROPS)) {
        let body_start = p_start + OPEN_PROPS.len();
        if body_start <= p_end {
            let props_block = &content[body_start..p_end];
            let mut cursor = 0;
            while let Some(open_lt) = props_block.get(cursor..).and_then(|s| s.find('<')) {
                let abs_open = cursor + open_lt;
                let rest = &props_block[abs_open..];
                if rest.starts_with("<!--") {
                    if let Some(end_c) = rest.find("-->") {
                        cursor = abs_open + end_c + 3;
                        continue;
                    }
                    break;
                }
                if rest.starts_with("</") {
                    cursor = abs_open + 2;
                    continue;
                }
                if let Some(open_gt) = rest.find('>') {
                    let tag_name = rest[1..open_gt].trim();
                    let val_start = abs_open + open_gt + 1;
                    let close_tag = format!("</{}>", tag_name);
                    if !tag_name.is_empty() {
                        if let Some(close_pos) = props_block.get(val_start..).and_then(|s| s.find(&close_tag)) {
                            let val = props_block[val_start..val_start + close_pos].trim();
                            properties.insert(tag_name, val);
                            cursor = val_start + close_pos + close_tag.len();
                            continue;
                        }
                    }
                }
                cursor = abs_open + 1;
            }
        }
    }

    let mut packages: Vec<WasmParsedPackage> = Vec::new();
    let mut cursor = 0;
    let mut idx = 0usize;

    const OPEN_DEP: &str = "<dependency>";
    const CLOSE_DEP: &str = "</dependency>";

    while let Some(dep_start) = content.get(cursor..).and_then(|s| s.find(OPEN_DEP)) {
        let abs_start = cursor + dep_start + OPEN_DEP.len();
        let Some(dep_end_rel) = content.get(abs_start..).and_then(|s| s.find(CLOSE_DEP)) else {
            break;
        };
        let block = &content[abs_start..abs_start + dep_end_rel];
        cursor = abs_start + dep_end_rel + CLOSE_DEP.len();

        let Some(group_id) = extract_tag_value(block, "groupId") else {
            continue;
        };
        let Some(artifact_id) = extract_tag_value(block, "artifactId") else {
            continue;
        };
        let Some(raw_ver) = extract_tag_value(block, "version") else {
            continue;
        };

        let (resolved_ver, prop_ref) = if raw_ver.starts_with("${") && raw_ver.ends_with('}') && raw_ver.len() > 3 {
            let key = &raw_ver[2..raw_ver.len() - 1];
            match properties.get(key) {
                Some(&v) => (v, Some(raw_ver.to_string())),
                None => (raw_ver, Some(raw_ver.to_string())),
            }
        } else {
            (raw_ver, None)
        };

        let is_dev_scope = extract_tag_value(block, "scope")
            .is_some_and(|s| s.eq_ignore_ascii_case("test") || s.eq_ignore_ascii_case("provided"));
        let scope = if is_dev_scope { "dev" } else { "runtime" };

        idx += 1;
        packages.push(WasmParsedPackage {
            id: format!("wasm-mvn-{}-{}", idx, artifact_id),
            ecosystem: "Maven".to_string(),
            name: format!("{}:{}", group_id, artifact_id),
            version: clean_version(resolved_ver).to_string(),
            raw_version: Some(raw_ver.to_string()),
            scope: scope.to_string(),
            source_file: filename.to_string(),
            source_type: "pom.xml".to_string(),
            resolved_from_property: prop_ref,
            stage_name: None,
        });
    }

    serde_json::to_string(&packages).unwrap_or_else(|_| "[]".to_string())
}

/// Parses Python requirements.txt coordinates.
#[wasm_bindgen]
pub fn parse_requirements_txt_wasm(content: &str, filename: &str) -> String {
    let mut packages: Vec<WasmParsedPackage> = Vec::new();
    for (i, raw_line) in content.lines().enumerate() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if line.is_empty() || line.starts_with('-') {
            continue;
        }
        let op_pos = line
            .find("==")
            .or_else(|| line.find(">="))
            .or_else(|| line.find("~="));
        if let Some(pos) = op_pos {
            let name = line[..pos].split('[').next().unwrap_or("").trim();
            let ver = clean_version(line[pos + 2..].split(',').next().unwrap_or(""));
            if !name.is_empty() && !ver.is_empty() {
                packages.push(WasmParsedPackage {
                    id: format!("wasm-pypi-{}-{}", i + 1, name),
                    ecosystem: "PyPI".to_string(),
                    name: name.to_string(),
                    version: ver.to_string(),
                    raw_version: Some(line.to_string()),
                    scope: "runtime".to_string(),
                    source_file: filename.to_string(),
                    source_type: "requirements.txt".to_string(),
                    resolved_from_property: None,
                    stage_name: None,
                });
            }
        }
    }
    serde_json::to_string(&packages).unwrap_or_else(|_| "[]".to_string())
}

/// Parses Dockerfile FROM base image instructions safely across arbitrary UTF-8 input.
#[wasm_bindgen]
pub fn parse_dockerfile_wasm(content: &str, filename: &str) -> String {
    let mut packages: Vec<WasmParsedPackage> = Vec::new();
    for (i, raw_line) in content.lines().enumerate() {
        let trimmed = raw_line.trim();
        let Some(prefix) = trimmed.get(..5) else {
            continue;
        };
        if !prefix.eq_ignore_ascii_case("FROM ") {
            continue;
        }
        let tokens: Vec<&str> = trimmed.split_whitespace().collect();
        let mut img_token = None;
        let mut stage_name = None;
        let mut k = 1;
        while k < tokens.len() {
            if tokens[k].starts_with("--") {
                k += 1;
                continue;
            }
            if img_token.is_none() {
                img_token = Some(tokens[k]);
            } else if tokens[k].eq_ignore_ascii_case("AS") && k + 1 < tokens.len() {
                stage_name = Some(tokens[k + 1].to_string());
                break;
            }
            k += 1;
        }
        if let Some(img) = img_token {
            let (name, tag) = match img.rsplit_once(':') {
                Some((n, t)) if !t.contains('/') => (n, t),
                _ => (img, "latest"),
            };
            packages.push(WasmParsedPackage {
                id: format!("wasm-docker-{}-{}", i + 1, name),
                ecosystem: "Docker".to_string(),
                name: name.to_string(),
                version: tag.to_string(),
                raw_version: Some(img.to_string()),
                scope: "runtime".to_string(),
                source_file: filename.to_string(),
                source_type: "Dockerfile".to_string(),
                resolved_from_property: None,
                stage_name,
            });
        }
    }
    serde_json::to_string(&packages).unwrap_or_else(|_| "[]".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_compare_semver() {
        assert_eq!(compare_semver_wasm("2.14.1", "2.17.1"), -1);
        assert_eq!(compare_semver_wasm("2.17.1", "2.17.1"), 0);
        assert_eq!(compare_semver_wasm("4.1.100.Final", "4.1.94.Final"), 1);
        assert_eq!(compare_semver_wasm("^1.2.3", "v1.2.3"), 0);
        // Pre-release ordering must match src/lib/semver.ts
        assert_eq!(compare_semver_wasm("2.0.0", "2.0.0-beta1"), 1);
        assert_eq!(compare_semver_wasm("2.0.0-beta1", "2.0.0"), -1);
        assert_eq!(compare_semver_wasm("2.0.0-alpha", "2.0.0-beta"), -1);
        assert_eq!(compare_semver_wasm("5.3.20.RELEASE", "5.3.20"), 0);
    }

    #[test]
    fn test_parse_pom_with_properties_and_malformed_order() {
        let pom = r#"
        <project>
          <properties><!-- comment --><log4j.version>2.14.1</log4j.version></properties>
          <dependencies>
            <dependency>
              <groupId>org.apache.logging.log4j</groupId>
              <artifactId>log4j-core</artifactId>
              <version>${log4j.version}</version>
            </dependency>
          </dependencies>
        </project>"#;
        let json = parse_pom_xml_wasm(pom, "pom.xml");
        let parsed: Vec<WasmParsedPackage> = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].name, "org.apache.logging.log4j:log4j-core");
        assert_eq!(parsed[0].version, "2.14.1");
        assert_eq!(parsed[0].resolved_from_property.as_deref(), Some("${log4j.version}"));

        // Adversarial reversed tags must not panic
        let malformed = "</properties><properties><dependency><groupId>a</groupId><artifactId>b</artifactId><version>1.0</version></dependency>";
        let malformed_json = parse_pom_xml_wasm(malformed, "bad.xml");
        let malformed_parsed: Vec<WasmParsedPackage> = serde_json::from_str(&malformed_json).unwrap();
        assert_eq!(malformed_parsed.len(), 1);
    }

    #[test]
    fn test_parse_requirements_and_dockerfile_utf8_safe() {
        let reqs = "cryptography==41.0.7\n# comment\nurllib3>=2.0.7\n";
        let r_json = parse_requirements_txt_wasm(reqs, "requirements.txt");
        let r_parsed: Vec<WasmParsedPackage> = serde_json::from_str(&r_json).unwrap();
        assert_eq!(r_parsed.len(), 2);

        let df = "🚀 comment line\nFROM node:16-alpine AS builder\nFROM openjdk:11-jre-slim AS runtime\n";
        let d_json = parse_dockerfile_wasm(df, "Dockerfile");
        let d_parsed: Vec<WasmParsedPackage> = serde_json::from_str(&d_json).unwrap();
        assert_eq!(d_parsed.len(), 2);
        assert_eq!(d_parsed[0].version, "16-alpine");
        assert_eq!(d_parsed[1].stage_name.as_deref(), Some("runtime"));
    }
}
