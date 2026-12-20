use crate::error::LtgError;
use crate::json_strict::{parse_strict_json, MAX_JSON_DEPTH};
use regex::Regex;
use serde_json::Value;
use std::sync::OnceLock;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DocKind {
    LlmsTxt,
    LlmsFullTxt,
    MarkdownDoc,
    ManifestJson,
}

#[derive(Debug, Clone)]
pub struct MarkdownLink {
    pub line: usize,
    pub column: usize,
    pub label: String,
    pub url: String,
    pub description: Option<String>,
    pub section: Option<String>,
    pub in_list: bool,
}

#[derive(Debug, Clone)]
pub struct TextChunk {
    pub heading: String,
    pub line: usize,
    pub text: String,
}

#[derive(Debug, Clone)]
pub struct LlmsDocument {
    pub has_bom: bool,
    pub raw: String,
    pub h1_titles: Vec<(usize, String)>,
    pub blockquotes: Vec<(usize, String)>,
    pub h2_sections: Vec<(usize, String, bool)>,
    pub links: Vec<MarkdownLink>,
    pub malformed_items: Vec<(usize, usize, String)>,
    pub html_comments: Vec<(usize, usize, String)>,
    pub chunks: Vec<TextChunk>,
}

#[derive(Debug, Clone)]
pub struct ManifestEntry {
    pub title: Option<String>,
    pub url: Option<String>,
    pub content: Option<String>,
    pub version: Option<String>,
    pub line: usize,
}

#[derive(Debug, Clone)]
pub struct Manifest {
    pub raw: String,
    pub name: Option<String>,
    pub version: Option<String>,
    pub source_url: Option<String>,
    pub license: Option<String>,
    pub updated_at: Option<String>,
    pub entries: Vec<ManifestEntry>,
    pub raw_keys_present: Vec<String>,
}

fn md_link_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"\[([^\]]*)\]\(((?:[^()]|\([^()]*\))*)\)").expect("valid markdown link regex")
    })
}

pub fn parse_llms_markdown(raw: &str) -> LlmsDocument {
    let has_bom = raw.starts_with('\u{feff}');
    let content = raw.strip_prefix('\u{feff}').unwrap_or(raw);

    let mut h1_titles = Vec::new();
    let mut blockquotes = Vec::new();
    let mut h2_sections = Vec::new();
    let mut links = Vec::new();
    let mut malformed_items = Vec::new();
    let mut html_comments = Vec::new();
    let mut chunks = Vec::new();

    let mut in_fence = false;
    let mut fence_marker: char = '`';
    let mut fence_len: usize = 0;

    let mut current_section: Option<String> = None;
    let mut current_chunk_heading = String::from("(preamble)");
    let mut current_chunk_line = 1usize;
    let mut current_chunk_buf = String::new();

    let mut in_comment = false;
    let mut comment_start_line = 1usize;
    let mut comment_start_col = 1usize;
    let mut comment_buf = String::new();

    for (idx, orig_line) in content.lines().enumerate() {
        let line_no = idx + 1;
        let trimmed = orig_line.trim_start();

        // Handle HTML comments spanning one or multiple lines outside code fences.
        if !in_fence {
            let mut cursor = 0usize;
            while cursor < orig_line.len() {
                if in_comment {
                    if let Some(end_rel) = orig_line[cursor..].find("-->") {
                        comment_buf.push_str(&orig_line[cursor..cursor + end_rel]);
                        html_comments.push((
                            comment_start_line,
                            comment_start_col,
                            comment_buf.clone(),
                        ));
                        comment_buf.clear();
                        in_comment = false;
                        cursor += end_rel + 3;
                    } else {
                        comment_buf.push_str(&orig_line[cursor..]);
                        comment_buf.push('\n');
                        break;
                    }
                } else if let Some(start_rel) = orig_line[cursor..].find("<!--") {
                    let abs_start = cursor + start_rel;
                    in_comment = true;
                    comment_start_line = line_no;
                    comment_start_col = orig_line[..abs_start].chars().count() + 1;
                    comment_buf.clear();
                    cursor = abs_start + 4;
                } else {
                    break;
                }
            }
        }

        // Toggle fenced code blocks (``` or ~~~).
        if let Some((ch, count)) = fence_prefix(trimmed) {
            if !in_fence {
                in_fence = true;
                fence_marker = ch;
                fence_len = count;
            } else if ch == fence_marker && count >= fence_len {
                in_fence = false;
            }
            push_chunk_line(&mut current_chunk_buf, orig_line);
            continue;
        }

        if in_fence {
            push_chunk_line(&mut current_chunk_buf, orig_line);
            continue;
        }

        // Strip inline HTML comments when inspecting structural syntax on the line.
        let visible_line = strip_inline_comments(orig_line);
        let vis_trimmed = visible_line.trim_start();

        // Headings (outside fenced code blocks).
        if let Some(h1_text) = vis_trimmed.strip_prefix("# ") {
            flush_chunk(
                &mut chunks,
                &current_chunk_heading,
                current_chunk_line,
                &mut current_chunk_buf,
            );
            let title = h1_text.trim().to_string();
            h1_titles.push((line_no, title.clone()));
            current_chunk_heading = if title.is_empty() {
                String::from("#")
            } else {
                title
            };
            current_chunk_line = line_no;
            continue;
        }
        if vis_trimmed == "#" {
            h1_titles.push((line_no, String::new()));
            continue;
        }

        if let Some(h2_text) = vis_trimmed.strip_prefix("## ") {
            flush_chunk(
                &mut chunks,
                &current_chunk_heading,
                current_chunk_line,
                &mut current_chunk_buf,
            );
            let title = h2_text.trim().to_string();
            let is_optional = title.eq_ignore_ascii_case("optional");
            h2_sections.push((line_no, title.clone(), is_optional));
            current_section = Some(title.clone());
            current_chunk_heading = title;
            current_chunk_line = line_no;
            continue;
        }

        if let Some(bq) = vis_trimmed.strip_prefix('>') {
            blockquotes.push((line_no, bq.trim().to_string()));
        }

        // List items: inspect llms.txt link list item conformance.
        let is_list_item = vis_trimmed.starts_with("- ") || vis_trimmed.starts_with("* ");
        if is_list_item {
            let item_body = vis_trimmed[2..].trim();
            if item_body.starts_with('[') || item_body.contains("](") {
                parse_list_link_item(
                    line_no,
                    &visible_line,
                    item_body,
                    current_section.as_deref(),
                    &mut links,
                    &mut malformed_items,
                );
            } else if current_section.is_some() && !item_body.is_empty() && item_body.contains('[') {
                malformed_items.push((line_no, 1, item_body.to_string()));
            }
        } else {
            // Non-list inline Markdown links.
            for caps in md_link_regex().captures_iter(&visible_line) {
                if let (Some(full), Some(lbl), Some(url)) =
                    (caps.get(0), caps.get(1), caps.get(2))
                {
                    let col = visible_line[..full.start()].chars().count() + 1;
                    // Ignore image syntax `![alt](src)` if preceded by `!`
                    let is_image = full.start() > 0
                        && visible_line.as_bytes()[full.start() - 1] == b'!';
                    if !is_image {
                        links.push(MarkdownLink {
                            line: line_no,
                            column: col,
                            label: lbl.as_str().trim().to_string(),
                            url: url.as_str().trim().to_string(),
                            description: None,
                            section: current_section.clone(),
                            in_list: false,
                        });
                    }
                }
            }
        }

        push_chunk_line(&mut current_chunk_buf, orig_line);
    }

    if in_comment {
        html_comments.push((comment_start_line, comment_start_col, comment_buf));
    }
    flush_chunk(
        &mut chunks,
        &current_chunk_heading,
        current_chunk_line,
        &mut current_chunk_buf,
    );

    LlmsDocument {
        has_bom,
        raw: raw.to_string(),
        h1_titles,
        blockquotes,
        h2_sections,
        links,
        malformed_items,
        html_comments,
        chunks,
    }
}

fn parse_list_link_item(
    line_no: usize,
    visible_line: &str,
    item_body: &str,
    section: Option<&str>,
    links: &mut Vec<MarkdownLink>,
    malformed_items: &mut Vec<(usize, usize, String)>,
) {
    let re = md_link_regex();
    let Some(caps) = re.captures(item_body) else {
        malformed_items.push((line_no, 1, item_body.to_string()));
        return;
    };
    let full = caps.get(0).unwrap();
    if full.start() != 0 {
        malformed_items.push((line_no, 1, item_body.to_string()));
        return;
    }

    let label = caps.get(1).unwrap().as_str().trim().to_string();
    let url = caps.get(2).unwrap().as_str().trim().to_string();
    let after = item_body[full.end()..].trim();
    let col = visible_line
        .find('[')
        .map(|pos| visible_line[..pos].chars().count() + 1)
        .unwrap_or(1);

    if label.is_empty() || url.is_empty() {
        malformed_items.push((line_no, col, item_body.to_string()));
        return;
    }

    let description = if after.is_empty() {
        None
    } else if let Some(desc) = after.strip_prefix(':') {
        Some(desc.trim().to_string())
    } else {
        malformed_items.push((line_no, col, item_body.to_string()));
        None
    };

    links.push(MarkdownLink {
        line: line_no,
        column: col,
        label,
        url,
        description,
        section: section.map(ToOwned::to_owned),
        in_list: true,
    });
}

fn fence_prefix(trimmed: &str) -> Option<(char, usize)> {
    let first = trimmed.chars().next()?;
    if first != '`' && first != '~' {
        return None;
    }
    let count = trimmed.chars().take_while(|&c| c == first).count();
    if count >= 3 {
        Some((first, count))
    } else {
        None
    }
}

fn strip_inline_comments(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut rest = line;
    while let Some(start) = rest.find("<!--") {
        out.push_str(&rest[..start]);
        if let Some(end_rel) = rest[start + 4..].find("-->") {
            rest = &rest[start + 4 + end_rel + 3..];
        } else {
            return out;
        }
    }
    out.push_str(rest);
    out
}

fn push_chunk_line(buf: &mut String, line: &str) {
    if !buf.is_empty() {
        buf.push('\n');
    }
    buf.push_str(line);
}

fn flush_chunk(chunks: &mut Vec<TextChunk>, heading: &str, line: usize, buf: &mut String) {
    let text = buf.trim().to_string();
    buf.clear();
    if !text.is_empty() {
        chunks.push(TextChunk {
            heading: heading.to_string(),
            line,
            text,
        });
    }
}

pub fn parse_manifest_json(raw: &str, path: &str) -> Result<Manifest, LtgError> {
    let val = parse_strict_json(raw, path, MAX_JSON_DEPTH)?;
    let obj = val
        .as_object()
        .ok_or_else(|| LtgError::parse(path, "manifest root must be a JSON object"))?;

    let raw_keys_present: Vec<String> = obj.keys().cloned().collect();

    let name = get_opt_string(obj, &["name", "projectTitle", "title"], path)?;
    let version = get_opt_string(obj, &["version"], path)?;
    let source_url = get_opt_string(obj, &["source_url", "sourceUrl", "url", "repository"], path)?;
    let license = get_opt_string(obj, &["license"], path)?;
    let updated_at = get_opt_string(obj, &["updated_at", "updatedAt", "as_of", "asOf"], path)?;

    let mut entries = Vec::new();
    for arr_key in ["entries", "chunks", "docs"] {
        if let Some(arr_val) = obj.get(arr_key) {
            let arr = arr_val.as_array().ok_or_else(|| {
                LtgError::parse(path, format!("manifest field '{arr_key}' must be an array"))
            })?;
            for (idx, item) in arr.iter().enumerate() {
                let item_obj = item.as_object().ok_or_else(|| {
                    LtgError::parse(
                        path,
                        format!("manifest '{arr_key}[{idx}]' must be a JSON object"),
                    )
                })?;
                let title = get_opt_string(item_obj, &["title", "name", "id"], path)?;
                let url = get_opt_string(item_obj, &["url", "path", "href"], path)?;
                let content =
                    get_opt_string(item_obj, &["content", "text", "description", "body"], path)?;
                let entry_version = get_opt_string(item_obj, &["version", "ref"], path)?;
                let line = url
                    .as_deref()
                    .or(title.as_deref())
                    .and_then(|needle| find_line_containing(raw, needle))
                    .unwrap_or(1);
                entries.push(ManifestEntry {
                    title,
                    url,
                    content,
                    version: entry_version,
                    line,
                });
            }
        }
    }

    Ok(Manifest {
        raw: raw.to_string(),
        name,
        version,
        source_url,
        license,
        updated_at,
        entries,
        raw_keys_present,
    })
}

fn get_opt_string(
    obj: &serde_json::Map<String, Value>,
    keys: &[&str],
    path: &str,
) -> Result<Option<String>, LtgError> {
    for key in keys {
        if let Some(v) = obj.get(*key) {
            if v.is_null() {
                return Ok(None);
            }
            let s = v.as_str().ok_or_else(|| {
                LtgError::parse(path, format!("manifest field '{key}' must be a string"))
            })?;
            return Ok(Some(s.trim().to_string()));
        }
    }
    Ok(None)
}

pub fn find_line_containing(text: &str, needle: &str) -> Option<usize> {
    if needle.is_empty() {
        return None;
    }
    for (idx, line) in text.lines().enumerate() {
        if line.contains(needle) {
            return Some(idx + 1);
        }
    }
    None
}
