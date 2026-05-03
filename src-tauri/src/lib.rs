use serde::Serialize;
use std::{collections::HashSet, fs, io, path::{Path, PathBuf}, time::Instant};
use std::io::Read;

#[derive(Serialize)]
struct DetectionItem {
    name: String,
    path: String,
    size: u64,
    kind: String,
}

#[derive(Serialize)]
struct DetectionResult {
    scanned_roots: Vec<String>,
    items: Vec<DetectionItem>,
    total_size: u64,
    elapsed_ms: u128,
}

#[tauri::command]
fn scan_cef_apps() -> Result<DetectionResult, String> {
    let start = Instant::now();
    let roots = scanning_roots();
    let mut items = Vec::new();
    let mut seen = HashSet::new();
    let mut detected_dirs = Vec::new();

    for root in roots.iter().filter(|root| root.exists()) {
        let walker = walkdir::WalkDir::new(root)
            .min_depth(1)
            .max_depth(12)
            .follow_links(false)
            .into_iter()
            .filter_entry(|entry| !is_ignored(entry.path()) && should_visit(entry));

        for entry in walker {
            let entry = match entry {
                Ok(entry) => entry,
                Err(_) => continue,
            };

            let path = entry.path();
            let candidate = detect_cef_candidate(path, &entry);
            let (app_path, kind) = match candidate {
                Some(candidate) => candidate,
                None => continue,
            };

            if !app_path.exists() {
                continue;
            }

            if is_under_existing(&app_path, &detected_dirs) {
                continue;
            }

            if !seen.insert(app_path.clone()) {
                continue;
            }

            let size = match size_for_path(&app_path) {
                Ok(size) => size,
                Err(_) => continue,
            };

            detected_dirs.push(app_path.clone());
            items.push(DetectionItem {
                name: friendly_app_name(&app_path),
                path: app_path.to_string_lossy().into_owned(),
                size,
                kind,
            });
        }
    }

    items.sort_by_key(|item| std::cmp::Reverse(item.size));
    let total_size = items.iter().map(|item| item.size).sum();

    Ok(DetectionResult {
        scanned_roots: roots.iter().map(|root| root.to_string_lossy().into_owned()).collect(),
        items,
        total_size,
        elapsed_ms: start.elapsed().as_millis(),
    })
}

fn scanning_roots() -> Vec<PathBuf> {
    let mut roots = Vec::new();

    #[cfg(target_os = "windows")]
    {
        if let Ok(program_files) = std::env::var("ProgramFiles") {
            roots.push(PathBuf::from(program_files));
        }
        if let Ok(program_files_x86) = std::env::var("ProgramFiles(x86)") {
            roots.push(PathBuf::from(program_files_x86));
        }
        if let Ok(local_appdata) = std::env::var("LOCALAPPDATA") {
            roots.push(PathBuf::from(local_appdata));
        }
        if let Ok(appdata) = std::env::var("APPDATA") {
            roots.push(PathBuf::from(appdata));
        }
    }

    #[cfg(target_os = "macos")]
    {
        roots.push(PathBuf::from("/Applications"));
        if let Ok(home) = std::env::var("HOME") {
            roots.push(PathBuf::from(format!("{}/Applications", home)));
            roots.push(PathBuf::from(format!("{}/Library/Application Support", home)));
        }
        roots.push(PathBuf::from("/Library/Application Support"));
    }

    #[cfg(target_os = "linux")]
    {
        roots.push(PathBuf::from("/opt"));
        roots.push(PathBuf::from("/usr/local"));
        roots.push(PathBuf::from("/usr/share"));
        if let Ok(home) = std::env::var("HOME") {
            roots.push(PathBuf::from(format!("{}/.local/share", home)));
        }
    }

    roots
}

fn dir_is_cef_app(path: &Path) -> bool {
    if let Some(name) = path.file_name().and_then(|name| name.to_str()) {
        let lower = name.to_ascii_lowercase();
        if lower.contains("chromium embedded framework.framework") {
            return true;
        }
        if (lower.contains("electron") || lower.contains("mini")) && lower.contains("framework.framework") {
            return true;
        }
        if lower.contains("cef") && (lower.contains("framework") || lower.contains("resources") || lower.contains("browser") || lower.contains("client")) {
            return true;
        }
    }
    false
}

fn detect_cef_candidate(path: &Path, entry: &walkdir::DirEntry) -> Option<(PathBuf, String)> {
    // skip noisy or irrelevant paths early
    let path_str = path.to_string_lossy().to_ascii_lowercase();
    if path_str.contains("$recycle.bin") || path_str.contains("onedrive") || path_str.contains("crashreporter") {
        return None;
    }

    if entry.file_type().is_dir() {
        if dir_is_cef_app(path) {
            return Some((app_root(path), "CEF 应用目录".to_string()));
        }
        return None;
    }

    let name = path.file_name()?.to_str()?.to_ascii_lowercase();

    if is_cef_marker_name(&name) {
        return Some((app_root(path), "CEF 组件".to_string()));
    }

    if is_scaled_pak(&name) {
        return Some((app_root(path), "CEF 资源包".to_string()));
    }

    if is_node_dll(&name) {
        if let Some(kind) = scan_node_sibling_exe(path) {
            return Some((app_root(path), kind));
        }
    }

    if file_is_candidate_for_content_scan(path) && file_contains_cef_signature(path) {
        return Some((app_root(path), "CEF 可执行文件".to_string()));
    }

    if name.contains("cef") && path.extension().is_some() {
        return Some((app_root(path), "CEF 关联文件".to_string()));
    }

    None
}

fn is_cef_marker_name(name: &str) -> bool {
    name.contains("libcef.dll")
        || name.contains("libcef.so")
        || name.contains("libcef.dylib")
        || name.contains("chrome_elf.dll")
        || name.contains("icudtl.dat")
        || name.contains("natives_blob.bin")
        || name.contains("snapshot_blob.bin")
        || name.contains("cef.pak")
        || name.contains("cef_100_percent.pak")
        || name.contains("cef_200_percent.pak")
        || name.contains("cef_sandbox.lib")
        || name.contains("cefclient")
        || name.contains("browser_subprocess")
        || name == "electron framework"
        || name == "libegl"
        || name == "libglesv2"
}

fn is_scaled_pak(name: &str) -> bool {
    name.contains("_100_") && name.ends_with(".pak")
}

fn is_node_dll(name: &str) -> bool {
    name.starts_with("node") && name.ends_with(".dll")
}

fn scan_node_sibling_exe(path: &Path) -> Option<String> {
    if let Some(dir) = path.parent() {
        if let Ok(entries) = std::fs::read_dir(dir) {
            for entry in entries.flatten() {
                let file_name = entry.file_name();
                let file_name = match file_name.to_str() {
                    Some(name) => name.to_ascii_lowercase(),
                    None => continue,
                };
                if file_name.contains("$recycle.bin") || file_name.contains("onedrive") {
                    continue;
                }
                if file_name.ends_with(".exe") {
                    let child = entry.path();
                    if child.is_file() {
                        if let Ok(data) = std::fs::read(&child) {
                            if data.windows(b"Mini Electron".len()).any(|w| w == b"Mini Electron") {
                                return Some("Mini Electron".to_string());
                            }
                            if data.windows(b"Mini Blink".len()).any(|w| w == b"Mini Blink") {
                                return Some("Mini Blink".to_string());
                            }
                        }
                    }
                }
            }
        }
    }
    None
}

fn file_is_candidate_for_content_scan(path: &Path) -> bool {
    if let Some(extension) = path.extension().and_then(|e| e.to_str()) {
        let ext = extension.to_ascii_lowercase();
        return matches!(ext.as_str(), "exe" | "dll" | "so" | "dylib" | "bin" | "pak" | "dat" | "appimage");
    }
    false
}

fn file_contains_cef_signature(path: &Path) -> bool {
    let patterns: &[&[u8]] = &[
        b"Chromium Embedded Framework",
        b"libcef",
        b"cef.pak",
        b"libcef.so",
        b"libcef.dll",
        b"Mini Electron",
        b"Mini Blink",
    ];

    let file = std::fs::File::open(path);
    if file.is_err() {
        return false;
    }

    let mut file = file.unwrap();
    // limit read size for speed (512KB)
    let mut buffer = vec![0u8; 1024 * 512];
    let read = match file.read(&mut buffer) {
        Ok(read) => read,
        Err(_) => return false,
    };

    let file_bytes = &buffer[..read];
    patterns.iter().any(|pattern| file_bytes.windows(pattern.len()).any(|window| window == *pattern))
}

fn app_root(path: &Path) -> PathBuf {
    let mut current = path.parent().unwrap_or(path).to_path_buf();
    for _ in 0..10 {
        if let Some(name) = current.file_name().and_then(|n| n.to_str()) {
            let lower = name.to_ascii_lowercase();
            if lower.ends_with(".app") || lower == "chromium embedded framework.framework" {
                return current;
            }
            if matches!(
                lower.as_str(),
                "contents" | "resources" | "frameworks" | "versions" | "locales" | "bin" | "lib" | "plugins" | "app"
            ) {
                if let Some(parent) = current.parent() {
                    current = parent.to_path_buf();
                    continue;
                }
            }
            // macOS: skip .framework bundles to find the containing .app
            if lower.ends_with(".framework") {
                if let Some(parent) = current.parent() {
                    current = parent.to_path_buf();
                    continue;
                }
            }
            // macOS framework version dir: skip "Versions/X" or "Versions/Current" in one step
            if lower == "current" || (lower.len() == 1 && lower.chars().all(|c| c.is_ascii_alphabetic())) {
                if let Some(parent) = current.parent() {
                    if let Some(grandparent) = parent.parent() {
                        current = grandparent.to_path_buf();
                        continue;
                    }
                }
            }
        }
        break;
    }
    current
}

fn is_ignored(path: &Path) -> bool {
    if let Some(name) = path.file_name().and_then(|name| name.to_str()) {
        matches!(name.to_ascii_lowercase().as_str(), ".git" | "node_modules" | "target" | "venv" | "__pycache__")
    } else {
        false
    }
}

fn is_under_existing(path: &Path, existing: &[PathBuf]) -> bool {
    existing.iter().any(|root| path.starts_with(root))
}

fn should_visit(entry: &walkdir::DirEntry) -> bool {
    if entry.depth() <= 2 {
        return true;
    }
    if let Some(name) = entry.file_name().to_str() {
        let lower = name.to_ascii_lowercase();

        // macOS framework version dirs: Versions/Current, Versions/A, etc.
        if lower == "current" || lower.len() == 1 {
            if let Some(parent) = entry.path().parent().and_then(|p| p.file_name()).and_then(|n| n.to_str()) {
                if parent.to_ascii_lowercase() == "versions" {
                    return true;
                }
            }
        }

        return lower.contains("cef")
            || lower.contains("chrome")
            || lower.contains("chromium")
            || lower.contains("browser")
            || lower.contains("electron")
            || lower.contains("edge")
            || lower.contains("wechat")
            || lower.contains("resources")
            || lower.contains("framework")
            || lower.contains("contents")
            || lower.contains("macos")
            || lower.contains("helper")
            || lower.contains("plugins")
            || lower.contains("versions")
            || lower.contains("lib")
            || lower.contains("bin");
    }
    true
}

fn friendly_app_name(path: &Path) -> String {
    if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
        let mut friendly = name.to_owned();
        if friendly.to_ascii_lowercase().ends_with(".app") {
            friendly.truncate(friendly.len() - 4);
        }
        friendly
    } else {
        path.to_string_lossy().into_owned()
    }
}

fn size_for_path(path: &Path) -> io::Result<u64> {
    if path.is_dir() {
        let mut total = 0u64;
        for entry in walkdir::WalkDir::new(path).follow_links(false).into_iter() {
            let entry = entry?;
            if entry.file_type().is_file() {
                if let Ok(metadata) = entry.metadata() {
                    total = total.saturating_add(metadata.len());
                }
            }
        }
        Ok(total)
    } else {
        fs::metadata(path).map(|metadata| metadata.len())
    }
}

#[tauri::command]
fn get_app_icon(app_path: String) -> Result<String, String> {
    let path = Path::new(&app_path);

    // Find .icns file in Contents/Resources/
    let resources_dir = path.join("Contents").join("Resources");
    if !resources_dir.is_dir() {
        return Err("no resources dir".to_string());
    }

    let icns_path = find_icns_path(&resources_dir).ok_or("no icns found")?;
    let icns_data = fs::read(icns_path).map_err(|e| e.to_string())?;
    let png_data = extract_icns_png(&icns_data).ok_or("no png in icns")?;
    let b64 = base64_encode(&png_data);

    Ok(format!("data:image/png;base64,{}", b64))
}

/// Find the best .icns file in a Resources directory.
fn find_icns_path(resources_dir: &Path) -> Option<PathBuf> {
    let dir = fs::read_dir(resources_dir).ok()?;
    dir.filter_map(|e| e.ok())
        .filter(|e| e.path().extension().is_some_and(|ext| ext == "icns"))
        .max_by_key(|e| e.metadata().map(|m| m.len()).unwrap_or(0))
        .map(|e| e.path())
}

/// Extract the largest embedded PNG from an .icns archive.
fn extract_icns_png(data: &[u8]) -> Option<Vec<u8>> {
    if data.len() < 8 || &data[0..4] != b"icns" {
        return None;
    }

    let total_len = u32::from_be_bytes([data[4], data[5], data[6], data[7]]) as usize;
    let total_len = total_len.min(data.len());
    let mut result: Option<Vec<u8>> = None;

    let mut offset = 8;
    while offset + 8 <= total_len {
        let entry_len = u32::from_be_bytes([
            data[offset + 4],
            data[offset + 5],
            data[offset + 6],
            data[offset + 7],
        ]) as usize;

        let icon_type = &data[offset..offset + 4];
        let is_png = icon_type == b"ic07"
            || icon_type == b"ic08"
            || icon_type == b"ic09"
            || icon_type == b"ic10";

        if is_png {
            let data_start = offset + 8;
            let data_end = offset + entry_len;
            if data_end > data_start && data_end <= data.len() {
                // Later entries are larger PNGs, so overwrite to keep the biggest
                result = Some(data[data_start..data_end].to_vec());
            }
        }

        if entry_len == 0 {
            break;
        }
        offset += entry_len;
    }

    result
}

fn base64_encode(data: &[u8]) -> String {
    const CHARS: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut result = String::with_capacity((data.len() + 2) / 3 * 4);

    for chunk in data.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = chunk.get(1).copied().unwrap_or(0) as u32;
        let b2 = chunk.get(2).copied().unwrap_or(0) as u32;
        let triple = (b0 << 16) | (b1 << 8) | b2;

        result.push(CHARS[((triple >> 18) & 0x3F) as usize] as char);
        result.push(CHARS[((triple >> 12) & 0x3F) as usize] as char);

        result.push(if chunk.len() > 1 {
            CHARS[((triple >> 6) & 0x3F) as usize] as char
        } else {
            '='
        });

        result.push(if chunk.len() > 2 {
            CHARS[(triple & 0x3F) as usize] as char
        } else {
            '='
        });
    }

    result
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_opener::init())
        .invoke_handler(tauri::generate_handler![scan_cef_apps, get_app_icon])
        .run(tauri::generate_context!())
        .expect("error while running tauri application");
}
