//! Wave R5-2 · Req 1: 全局悬浮快取条（Quick Access）纯离线后端内核

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicIsize, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

use rusqlite::params;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::commands_ch02::{current_masking_mode, V6MaskingMode};
use crate::core::audit_chain;
use crate::core::clipboard;
use crate::core::entities::{EntityAttributes, UsageAction, UsageContext, UsageKind};
use crate::core::storage::sqlcipher::repo;
use crate::core::totp;
use crate::ipc::{IpcError, RecordUsageEventRequest};
use crate::runtime::VaultRuntime;

pub const QUICK_ACCESS_WINDOW_LABEL: &str = "quick-access";
pub const DEFAULT_QUICK_ACCESS_HOTKEY: &str = "Ctrl+Shift+Space";
pub const QUICK_ACCESS_DEFAULT_LIMIT: usize = 5;
pub const QUICK_ACCESS_CLIPBOARD_TTL_SECS: u64 = 30;
pub const EVENT_QUICK_ACCESS_STATE_CHANGED: &str = "vault://quick-access-state-changed";

const META_QUICK_ACCESS_HOTKEY: &str = "quick_access_hotkey_v1";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QuickAccessStatus {
    Locked,
    FullMask,
    Ready,
    Empty,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuickAccessStateDto {
    pub status: QuickAccessStatus,
    pub biometric_ready: bool,
    pub hotkey: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hotkey_conflict: Option<String>,
    pub masking_mode: String,
    pub status_message: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuickAccessItemDto {
    pub entity_id: String,
    pub title: String,
    pub entity_type: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub domain: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username_display: Option<String>,
    pub has_totp: bool,
    pub has_password: bool,
    pub av_pointer: String,
    pub usage_count: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_used_at_ms: Option<i64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QuickAccessCopyKind {
    Password,
    Totp,
    AvPointer,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuickAccessCopyResultDto {
    pub ok: bool,
    pub action: String,
    pub ttl_secs: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remaining_secs: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pointer: Option<String>,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuickAccessTotpPreviewDto {
    pub entity_id: String,
    pub masked_code: String,
    pub remaining_secs: u64,
    pub period_secs: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedHotkey {
    pub modifiers: u32,
    pub vk: u32,
    pub canonical: String,
}

static PREV_FOREGROUND_HWND: AtomicIsize = AtomicIsize::new(0);
static HOTKEY_CONFLICT: OnceLock<Mutex<Option<String>>> = OnceLock::new();
static CURRENT_HOTKEY: OnceLock<Mutex<String>> = OnceLock::new();
static HOTKEY_GENERATION: AtomicU64 = AtomicU64::new(1);
static EPHEMERAL_VISIBLE: AtomicBool = AtomicBool::new(false);

#[cfg(windows)]
struct ActiveHotkeyListener {
    thread_id: Arc<AtomicU32>,
    handle: std::thread::JoinHandle<()>,
    hotkey: String,
}

#[cfg(windows)]
static ACTIVE_HOTKEY_LISTENER: Mutex<Option<ActiveHotkeyListener>> = Mutex::new(None);

#[cfg(any(windows, test))]
fn should_reuse_hotkey_listener(
    same_hotkey: bool,
    listener_alive: bool,
    has_conflict: bool,
) -> bool {
    same_hotkey && listener_alive && !has_conflict
}

/// 串行化热键监听器的“判定 → 停旧 → 派生新线程 → 安装 handle”整个临界区。
/// 调用方回调不得反向获取该槽位锁；新线程启动路径也不得回读此锁，避免自锁。
#[cfg(any(windows, test))]
fn with_hotkey_listener_slot<L, E>(
    active: &Mutex<Option<L>>,
    reuse: impl FnOnce(&L) -> bool,
    stop_old: impl FnOnce(L),
    commit: impl FnOnce(),
    spawn_new: impl FnOnce() -> Result<L, E>,
) -> Result<bool, E> {
    let mut guard = active
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if let Some(existing) = guard.as_ref() {
        if reuse(existing) {
            commit();
            return Ok(true);
        }
    }
    if let Some(old) = guard.take() {
        stop_old(old);
    }
    let listener = spawn_new()?;
    commit();
    *guard = Some(listener);
    Ok(false)
}

fn hotkey_conflict_slot() -> &'static Mutex<Option<String>> {
    HOTKEY_CONFLICT.get_or_init(|| Mutex::new(None))
}

fn current_hotkey_slot() -> &'static Mutex<String> {
    CURRENT_HOTKEY.get_or_init(|| Mutex::new(DEFAULT_QUICK_ACCESS_HOTKEY.to_string()))
}

pub fn current_hotkey_string() -> String {
    current_hotkey_slot()
        .lock()
        .map(|s| s.clone())
        .unwrap_or_else(|_| DEFAULT_QUICK_ACCESS_HOTKEY.to_string())
}

pub fn current_hotkey_conflict() -> Option<String> {
    hotkey_conflict_slot()
        .lock()
        .ok()
        .and_then(|g| g.clone())
}

pub fn parse_hotkey(raw: &str) -> Result<ParsedHotkey, IpcError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(IpcError::invalid_argument("热键不能为空"));
    }
    let parts: Vec<&str> = trimmed
        .split('+')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    if parts.len() < 2 {
        return Err(IpcError::invalid_argument(
            "热键至少需包含一个修饰键与一个主键（例如 Ctrl+Shift+Space）",
        ));
    }
    let mut has_ctrl = false;
    let mut has_alt = false;
    let mut has_shift = false;
    let mut has_win = false;
    let mut mods: u32 = 0x4000;
    for &m in &parts[..parts.len() - 1] {
        match m.to_ascii_lowercase().as_str() {
            "ctrl" | "control" => { has_ctrl = true; mods |= 0x0002; }
            "alt" | "option" => { has_alt = true; mods |= 0x0001; }
            "shift" => { has_shift = true; mods |= 0x0004; }
            "win" | "super" | "cmd" | "meta" => { has_win = true; mods |= 0x0008; }
            other => return Err(IpcError::invalid_argument(format!("不支持的修饰键：{other}"))),
        }
    }
    let key_raw = parts[parts.len() - 1];
    let (vk, key_label): (u32, String) = match key_raw.to_ascii_lowercase().as_str() {
        "space" => (0x20, "Space".to_string()),
        "enter" | "return" => (0x0D, "Enter".to_string()),
        "tab" => (0x09, "Tab".to_string()),
        "backspace" => (0x08, "Backspace".to_string()),
        "esc" | "escape" => (0x1B, "Esc".to_string()),
        "up" => (0x26, "Up".to_string()),
        "down" => (0x28, "Down".to_string()),
        s if s.len() == 1 => {
            let ch = s.chars().next().unwrap();
            if ch.is_ascii_alphanumeric() {
                let upper = ch.to_ascii_uppercase();
                (upper as u32, upper.to_string())
            } else {
                return Err(IpcError::invalid_argument(format!("不支持的主键：{key_raw}")));
            }
        }
        s if s.starts_with('f') && s.len() >= 2 => {
            let num: u32 = s[1..].parse().map_err(|_| IpcError::invalid_argument(format!("不支持的功能键：{key_raw}")))?;
            if !(1..=12).contains(&num) {
                return Err(IpcError::invalid_argument(format!("功能键仅支持 F1-F12：{key_raw}")));
            }
            (0x70 + (num - 1), format!("F{num}"))
        }
        _ => return Err(IpcError::invalid_argument(format!("不支持的主键：{key_raw}"))),
    };
    let mut canonical_parts = Vec::new();
    if has_ctrl { canonical_parts.push("Ctrl".to_string()); }
    if has_alt { canonical_parts.push("Alt".to_string()); }
    if has_shift { canonical_parts.push("Shift".to_string()); }
    if has_win { canonical_parts.push("Win".to_string()); }
    canonical_parts.push(key_label);
    Ok(ParsedHotkey { modifiers: mods, vk, canonical: canonical_parts.join("+") })
}
#[cfg(windows)]
pub fn capture_foreground_hwnd() {
    use windows::Win32::UI::WindowsAndMessaging::GetForegroundWindow;
    let hwnd = unsafe { GetForegroundWindow() };
    PREV_FOREGROUND_HWND.store(hwnd.0 as isize, Ordering::SeqCst);
}

pub fn ensure_quick_access_window(app: &tauri::AppHandle) -> Result<tauri::WebviewWindow, IpcError> {
    use tauri::{Manager, WebviewUrl, WebviewWindowBuilder};
    if let Some(existing) = app.get_webview_window(QUICK_ACCESS_WINDOW_LABEL) {
        return Ok(existing);
    }
    #[allow(unused_mut)]
    let mut builder = WebviewWindowBuilder::new(
        app,
        QUICK_ACCESS_WINDOW_LABEL,
        WebviewUrl::App("index.html?mode=quick-access".into()),
    )
    .title("Anchor Vault Quick Access")
    .inner_size(560.0, 420.0)
    .resizable(false)
    .decorations(false)
    .transparent(true)
    .always_on_top(true)
    .skip_taskbar(true)
    .visible(false)
    .center();
    #[cfg(target_os = "windows")]
    {
        if let Some(session_dir) = crate::current_webview_session_dir() {
            builder = builder.data_directory(session_dir);
        }
    }
    builder.build()
    .map_err(|err| IpcError::storage(format!("创建悬浮快取窗口失败：{err}")))
}

#[cfg(not(windows))]
pub fn capture_foreground_hwnd() {}

#[cfg(windows)]
pub fn restore_foreground_hwnd() -> bool {
    use std::ffi::c_void;
    use windows::Win32::Foundation::HWND;
    use windows::Win32::System::Threading::{AttachThreadInput, GetCurrentThreadId};
    use windows::Win32::UI::WindowsAndMessaging::{
        BringWindowToTop, GetForegroundWindow, GetWindowThreadProcessId, IsWindow,
        SetForegroundWindow,
    };

    let raw = PREV_FOREGROUND_HWND.swap(0, Ordering::SeqCst);
    if raw == 0 {
        return false;
    }
    let target = HWND(raw as *mut c_void);
    unsafe {
        if !IsWindow(Some(target)).as_bool() {
            return false;
        }
        let fg = GetForegroundWindow();
        let target_tid = GetWindowThreadProcessId(target, None);
        let fg_tid = if !fg.0.is_null() {
            GetWindowThreadProcessId(fg, None)
        } else {
            GetCurrentThreadId()
        };
        let attached = if target_tid != 0 && fg_tid != 0 && target_tid != fg_tid {
            AttachThreadInput(fg_tid, target_tid, true).as_bool()
        } else {
            false
        };
        let _ = BringWindowToTop(target);
        let ok = SetForegroundWindow(target).as_bool();
        if attached {
            let _ = AttachThreadInput(fg_tid, target_tid, false);
        }
        ok
    }
}

#[cfg(not(windows))]
pub fn restore_foreground_hwnd() -> bool {
    false
}

pub fn set_ephemeral_visible(visible: bool) {
    EPHEMERAL_VISIBLE.store(visible, Ordering::SeqCst);
}

#[allow(dead_code)]
pub fn is_ephemeral_visible() -> bool {
    EPHEMERAL_VISIBLE.load(Ordering::SeqCst)
}

pub fn on_vault_locked_or_full_mask() {
    let _ = clipboard::clear_if_owned();
    PREV_FOREGROUND_HWND.store(0, Ordering::SeqCst);
    EPHEMERAL_VISIBLE.store(false, Ordering::SeqCst);
}

#[cfg(windows)]
pub fn start_hotkey_listener(
    app: tauri::AppHandle,
    initial_hotkey: Option<String>,
) -> Result<String, IpcError> {
    let hotkey_str = initial_hotkey
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(DEFAULT_QUICK_ACCESS_HOTKEY);
    let parsed = parse_hotkey(hotkey_str)?;
    let canonical = parsed.canonical.clone();
    with_hotkey_listener_slot(
        &ACTIVE_HOTKEY_LISTENER,
        |existing| {
            should_reuse_hotkey_listener(
                existing.hotkey == canonical,
                !existing.handle.is_finished(),
                current_hotkey_conflict().is_some(),
            )
        },
        |old| {
            // 必须先推进代次再停旧线程：若旧线程尚未启动，它看到代次不一致会直接退出，
            // 不会在 stop 之后才向系统注册热键并成为孤儿。
            let _ = HOTKEY_GENERATION.fetch_add(1, Ordering::SeqCst);
            stop_hotkey_listener(old);
        },
        || {
            if let Ok(mut slot) = current_hotkey_slot().lock() {
                *slot = canonical.clone();
            }
        },
        || {
            let gen = HOTKEY_GENERATION.fetch_add(1, Ordering::SeqCst) + 1;
            let parsed_clone = parsed.clone();
            let thread_id = Arc::new(AtomicU32::new(0));
            let thread_id_for_thread = Arc::clone(&thread_id);

            let handle = std::thread::Builder::new()
                .name("anchor-quick-access-hotkey".to_string())
                .spawn(move || {
            use tauri::{Emitter, Manager};
            use windows::Win32::System::Threading::GetCurrentThreadId;
            use windows::Win32::UI::Input::KeyboardAndMouse::{
                RegisterHotKey, UnregisterHotKey, HOT_KEY_MODIFIERS,
            };
            use windows::Win32::UI::WindowsAndMessaging::{
                GetMessageW, PeekMessageW, MSG, PM_NOREMOVE, WM_HOTKEY,
            };

            const HOTKEY_ID: i32 = 0xA521;
            thread_id_for_thread.store(
                unsafe { GetCurrentThreadId() },
                Ordering::SeqCst,
            );
            if HOTKEY_GENERATION.load(Ordering::SeqCst) != gen {
                return;
            }
            let mut msg = MSG::default();
            unsafe {
                let _ = PeekMessageW(&mut msg, None, 0, 0, PM_NOREMOVE);
            }
            if HOTKEY_GENERATION.load(Ordering::SeqCst) != gen {
                return;
            }

            let reg_res = unsafe {
                RegisterHotKey(
                    None,
                    HOTKEY_ID,
                    HOT_KEY_MODIFIERS(parsed_clone.modifiers),
                    parsed_clone.vk,
                )
            };
            if let Err(err) = reg_res {
                if let Ok(mut conflict) = hotkey_conflict_slot().lock() {
                    *conflict = Some(format!(
                        "全局热键 {} 已被系统或其他应用占用（{}），请在设置页更换",
                        parsed_clone.canonical, err
                    ));
                }
                let _ = app.emit(EVENT_QUICK_ACCESS_STATE_CHANGED, "hotkey_conflict");
                return;
            }
            if let Ok(mut conflict) = hotkey_conflict_slot().lock() {
                *conflict = None;
            }

            loop {
                if HOTKEY_GENERATION.load(Ordering::SeqCst) != gen {
                    break;
                }
                let ok = unsafe { GetMessageW(&mut msg, None, 0, 0) };
                if !ok.as_bool() || HOTKEY_GENERATION.load(Ordering::SeqCst) != gen {
                    break;
                }
                if msg.message == WM_HOTKEY && msg.wParam.0 == HOTKEY_ID as usize {
                    if let Some(win) = app.get_webview_window(QUICK_ACCESS_WINDOW_LABEL) {
                        if win.is_visible().unwrap_or(false) {
                            let _ = win.hide();
                            set_ephemeral_visible(false);
                            restore_foreground_hwnd();
                        } else {
                            capture_foreground_hwnd();
                            let _ = win.center();
                            let _ = win.show();
                            let _ = win.set_focus();
                            set_ephemeral_visible(true);
                        }
                    } else {
                        capture_foreground_hwnd();
                        if let Ok(win) = ensure_quick_access_window(&app) {
                            let _ = win.center();
                            let _ = win.show();
                            let _ = win.set_focus();
                            set_ephemeral_visible(true);
                        }
                    }
                    let _ = app.emit(EVENT_QUICK_ACCESS_STATE_CHANGED, "hotkey_toggled");
                }
            }

            unsafe {
                let _ = UnregisterHotKey(None, HOTKEY_ID);
            }
                })
                .map_err(|err| {
                    IpcError::storage(format!("启动全局热键监听线程失败：{err}"))
                })?;
            Ok::<ActiveHotkeyListener, IpcError>(ActiveHotkeyListener {
                thread_id,
                handle,
                hotkey: canonical.clone(),
            })
        },
    )?;

    Ok(parsed.canonical)
}

#[cfg(windows)]
fn stop_hotkey_listener(listener: ActiveHotkeyListener) {
    use windows::Win32::Foundation::{LPARAM, WPARAM};
    use windows::Win32::UI::WindowsAndMessaging::{PostThreadMessageW, WM_QUIT};
    let thread_id = listener.thread_id.load(Ordering::SeqCst);
    if thread_id != 0 && !listener.handle.is_finished() {
        unsafe {
            let _ = PostThreadMessageW(thread_id, WM_QUIT, WPARAM(0), LPARAM(0));
        }
    }
    let _ = listener.handle.join();
}

#[cfg(not(windows))]
pub fn start_hotkey_listener(
    _app: tauri::AppHandle,
    initial_hotkey: Option<String>,
) -> Result<String, IpcError> {
    let hotkey_str = initial_hotkey
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(DEFAULT_QUICK_ACCESS_HOTKEY);
    let parsed = parse_hotkey(hotkey_str)?;
    if let Ok(mut slot) = current_hotkey_slot().lock() {
        *slot = parsed.canonical.clone();
    }
    Ok(parsed.canonical)
}

#[allow(dead_code)]
pub fn load_saved_hotkey(runtime: &VaultRuntime) -> String {
    runtime
        .with_session(|session| {
            let val: Option<String> = session
                .db
                .conn()
                .query_row(
                    "SELECT value FROM _meta WHERE key = ?1;",
                    params![META_QUICK_ACCESS_HOTKEY],
                    |row| row.get(0),
                )
                .ok();
            Ok(val)
        })
        .ok()
        .flatten()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(current_hotkey_string)
}

pub fn save_hotkey(runtime: &VaultRuntime, hotkey: &str) -> Result<String, IpcError> {
    let parsed = parse_hotkey(hotkey)?;
    runtime.with_session(|session| {
        session
            .db
            .conn()
            .execute(
                "INSERT INTO _meta(key, value) VALUES (?1, ?2)
                 ON CONFLICT(key) DO UPDATE SET value = excluded.value;",
                params![META_QUICK_ACCESS_HOTKEY, parsed.canonical],
            )
            .map_err(|err| IpcError::storage(format!("保存全局热键配置失败：{err}")))?;
        Ok(())
    })?;
    if let Ok(mut slot) = current_hotkey_slot().lock() {
        *slot = parsed.canonical.clone();
    }
    Ok(parsed.canonical)
}
pub fn get_quick_access_state(runtime: &VaultRuntime) -> QuickAccessStateDto {
    let mode = current_masking_mode();
    let masking_mode = match mode {
        V6MaskingMode::Full => "full",
        V6MaskingMode::Balanced => "balanced",
        V6MaskingMode::Off => "off",
    }
    .to_string();
    let biometric_ready = crate::core::biometric::load_bio_slot(runtime.data_dir()).is_some();
    let hotkey = current_hotkey_string();
    let hotkey_conflict = current_hotkey_conflict();

    if runtime.is_locked() {
        return QuickAccessStateDto {
            status: QuickAccessStatus::Locked,
            biometric_ready,
            hotkey,
            hotkey_conflict,
            masking_mode,
            status_message: "金库已锁定，请在浮窗内直接刷脸/指纹解锁或输入主口令".to_string(),
        };
    }

    if mode == V6MaskingMode::Full {
        return QuickAccessStateDto {
            status: QuickAccessStatus::FullMask,
            biometric_ready,
            hotkey,
            hotkey_conflict,
            masking_mode,
            status_message: "公共防窥中 · 已屏蔽明文与快捷复制".to_string(),
        };
    }

    let has_any = runtime
        .with_session(|session| {
            let count: i64 = session
                .db
                .conn()
                .query_row(
                    "SELECT COUNT(1) FROM entities WHERE archived_at IS NULL AND COALESCE(lifecycle_status, 'active') NOT IN ('archived', 'deleted_upstream') AND entity_type IN ('platform_account', 'cloud_account');",
                    [],
                    |row| row.get(0),
                )
                .unwrap_or(0);
            Ok(count > 0)
        })
        .unwrap_or(false);

    if !has_any {
        return QuickAccessStateDto {
            status: QuickAccessStatus::Empty,
            biometric_ready,
            hotkey,
            hotkey_conflict,
            masking_mode,
            status_message: "金库暂无可用账号凭据，请前往主窗口导入或新建".to_string(),
        };
    }

    QuickAccessStateDto {
        status: QuickAccessStatus::Ready,
        biometric_ready,
        hotkey,
        hotkey_conflict,
        masking_mode,
        status_message: "就绪".to_string(),
    }
}

fn mask_username(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    if let Some((local, domain)) = trimmed.split_once('@') {
        let head: String = local.chars().take(2).collect();
        return format!("{head}***@{domain}");
    }
    let chars: Vec<char> = trimmed.chars().collect();
    if chars.len() <= 2 {
        return format!("{}*", chars[0]);
    }
    let head: String = chars.iter().take(2).collect();
    format!("{head}***")
}

pub fn search_quick_access(
    runtime: &VaultRuntime,
    query: &str,
    limit: Option<usize>,
) -> Result<Vec<QuickAccessItemDto>, IpcError> {
    if runtime.is_locked() {
        return Err(IpcError::crypto_locked("金库已锁定，请先解锁"));
    }
    let max_items = limit.unwrap_or(QUICK_ACCESS_DEFAULT_LIMIT).clamp(1, 10);
    let needle = query.trim().to_ascii_lowercase();
    let full_mask = current_masking_mode() == V6MaskingMode::Full;

    runtime.with_session(|session| {
        let mut usage_map: HashMap<String, (i64, Option<i64>)> = HashMap::new();
        if let Ok(mut stmt) = session.db.conn().prepare(
            "SELECT target_entity_id, COUNT(1) AS cnt, MAX(occurred_at) AS last_ts
             FROM usage_events
             GROUP BY target_entity_id;",
        ) {
            if let Ok(rows) = stmt.query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, Option<i64>>(2)?,
                ))
            }) {
                for r in rows.flatten() {
                    usage_map.insert(r.0, (r.1, r.2));
                }
            }
        }

        let mut stmt = session
            .db
            .conn()
            .prepare(
                "SELECT id, entity_type, display_name, attributes_json, updated_at
                 FROM entities
                 WHERE archived_at IS NULL
                   AND COALESCE(lifecycle_status, 'active') NOT IN ('archived', 'deleted_upstream')
                   AND entity_type IN ('platform_account', 'cloud_account')
                 ORDER BY updated_at DESC
                 LIMIT 500;",
            )
            .map_err(|err| IpcError::storage(format!("查询快速检索条目失败：{err}")))?;

        let rows = stmt
            .query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, i64>(4)?,
                ))
            })
            .map_err(|err| IpcError::storage(format!("读取快速检索行失败：{err}")))?;

        let mut scored: Vec<(i64, i64, QuickAccessItemDto)> = Vec::new();
        for row in rows.flatten() {
            let (id, entity_type, display_name, attrs_json, updated_at) = row;
            let Ok(attrs) = serde_json::from_str::<EntityAttributes>(&attrs_json) else {
                continue;
            };

            let (domain, username, has_totp, has_password, alias_hint, field_name) = match &attrs {
                EntityAttributes::PlatformAccount(acct) => (
                    acct.login_url
                        .as_deref()
                        .and_then(crate::core::native_messaging::normalize_domain),
                    acct.handle.clone(),
                    acct.totp_secret_ref.is_some(),
                    acct.password_ref.is_some(),
                    Some(acct.platform_name.clone()),
                    if acct.password_ref.is_some() { "password" } else { "api_key" },
                ),
                EntityAttributes::CloudAccount(cloud) => (
                    crate::core::native_messaging::normalize_domain(&cloud.console_url),
                    cloud.account_id.clone(),
                    false,
                    cloud.root_credential_ref.is_some(),
                    cloud.account_id.clone(),
                    "password",
                ),
                _ => continue,
            };

            let (usage_count, last_used_at) = usage_map.get(&id).copied().unwrap_or((0, None));
            let mut match_score: i64 = 0;
            if !needle.is_empty() {
                let title_l = display_name.to_ascii_lowercase();
                let domain_l = domain.as_deref().unwrap_or("").to_ascii_lowercase();
                let alias_l = alias_hint.as_deref().unwrap_or("").to_ascii_lowercase();
                let user_l = username.as_deref().unwrap_or("").to_ascii_lowercase();
                let id_l = id.to_ascii_lowercase();

                if domain_l == needle {
                    match_score += 1000;
                } else if !domain_l.is_empty() && domain_l.contains(&needle) {
                    match_score += 600;
                }
                if title_l == needle {
                    match_score += 800;
                } else if title_l.contains(&needle) {
                    match_score += 400;
                }
                if !alias_l.is_empty() && alias_l.contains(&needle) {
                    match_score += 300;
                }
                if !user_l.is_empty() && user_l.contains(&needle) {
                    match_score += 200;
                }
                if id_l.contains(&needle) {
                    match_score += 100;
                }
                if match_score == 0 {
                    continue;
                }
            }

            let username_display = username.as_deref().map(|u| {
                if full_mask {
                    mask_username(u)
                } else {
                    u.to_string()
                }
            });

            let dto = QuickAccessItemDto {
                entity_id: id.clone(),
                title: display_name,
                entity_type,
                domain,
                username_display,
                has_totp,
                has_password,
                av_pointer: format!("av://entity/{id}/{field_name}"),
                usage_count,
                last_used_at_ms: last_used_at,
            };
            let hot_score = match_score + usage_count * 10;
            scored.push((hot_score, updated_at, dto));
        }

        scored.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)));
        Ok(scored
            .into_iter()
            .take(max_items)
            .map(|(_, _, dto)| dto)
            .collect())
    })
}
pub fn copy_quick_access_item(
    runtime: &VaultRuntime,
    entity_id: &str,
    kind: QuickAccessCopyKind,
    clipboard_override: Option<&dyn clipboard::ClipboardBackend>,
) -> Result<QuickAccessCopyResultDto, IpcError> {
    if runtime.is_locked() {
        return Err(IpcError::crypto_locked("金库已锁定，请先解锁"));
    }
    if current_masking_mode() == V6MaskingMode::Full {
        return Err(IpcError::validation_failed(
            "公共防窥模式已开启，已屏蔽明文与快捷复制，请先解除防窥",
        ));
    }

    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();

    runtime.with_session(|session| {
        let detail = repo::get_entity(&session.db, entity_id)?;
        let entity = &detail.entity;

        match kind {
            QuickAccessCopyKind::AvPointer => {
                let field = match &entity.attributes {
                    EntityAttributes::PlatformAccount(acct) if acct.password_ref.is_some() => "password",
                    EntityAttributes::PlatformAccount(acct) if acct.totp_secret_ref.is_some() => "totp_secret",
                    _ => "api_key",
                };
                let pointer = format!("av://entity/{}/{field}", entity.id);
                if let Some(cb) = clipboard_override {
                    clipboard::write_private(cb, &pointer)
                        .map_err(|e| IpcError::storage(format!("写入剪贴板失败：{e}")))?;
                } else {
                    clipboard::copy_private(&pointer, QUICK_ACCESS_CLIPBOARD_TTL_SECS)
                        .map_err(|e| IpcError::storage(format!("写入隐私剪贴板失败：{e}")))?;
                }
                Ok(QuickAccessCopyResultDto {
                    ok: true,
                    action: "pointer_copied".to_string(),
                    ttl_secs: QUICK_ACCESS_CLIPBOARD_TTL_SECS,
                    remaining_secs: None,
                    pointer: Some(pointer),
                    message: "安全引用指针已复制（不含明文）".to_string(),
                })
            }
            QuickAccessCopyKind::Password => {
                let secret_ref = match &entity.attributes {
                    EntityAttributes::PlatformAccount(acct) => acct.password_ref.as_ref(),
                    EntityAttributes::CloudAccount(cloud) => cloud.root_credential_ref.as_ref(),
                    _ => None,
                }
                .ok_or_else(|| IpcError::not_found("该条目未保存可复制的密码或密钥"))?;

                let raw_bytes = Zeroizing::new(
                    session
                        .cold
                        .get(&secret_ref.cold_blob_id)
                        .map_err(IpcError::storage)?,
                );
                let secret = Zeroizing::new(
                    String::from_utf8(raw_bytes.to_vec())
                        .map_err(|_| IpcError::storage("密料冷块不是有效的 UTF-8 文本"))?,
                );

                if let Some(cb) = clipboard_override {
                    clipboard::write_private(cb, &secret)
                        .map_err(|e| IpcError::storage(format!("写入剪贴板失败：{e}")))?;
                } else {
                    clipboard::copy_private(&secret, QUICK_ACCESS_CLIPBOARD_TTL_SECS)
                        .map_err(|e| IpcError::storage(format!("写入隐私剪贴板失败：{e}")))?;
                }
                let _ = repo::record_usage_event(
                    &session.db,
                    &RecordUsageEventRequest {
                        action: Some(UsageAction::PrivateCopy),
                        kind: Some(UsageKind::PrivateCopy),
                        target_entity_id: entity.id.clone(),
                        target_field: Some("password".to_string()),
                        platform_id: None,
                        group_id: entity.group_ids.first().cloned(),
                        context: UsageContext::Vault,
                        occurred_at: None,
                        session_id: None,
                        detail: Some("quick_access_password".to_string()),
                    },
                );
                let _ = audit_chain::append_audit_event(
                    session.db.conn(),
                    "quick_access_copy_password",
                    "user_quick_access",
                    Some(&entity.id),
                    &serde_json::json!({
                        "title": entity.display_name,
                        "ttl_secs": QUICK_ACCESS_CLIPBOARD_TTL_SECS
                    }),
                    (now_secs as i64) * 1000,
                );
                Ok(QuickAccessCopyResultDto {
                    ok: true,
                    action: "password_copied".to_string(),
                    ttl_secs: QUICK_ACCESS_CLIPBOARD_TTL_SECS,
                    remaining_secs: None,
                    pointer: None,
                    message: "密码已复制到隐私剪贴板（30 秒后自动擦除）".to_string(),
                })
            }
            QuickAccessCopyKind::Totp => {
                let totp_ref = match &entity.attributes {
                    EntityAttributes::PlatformAccount(acct) => acct.totp_secret_ref.as_ref(),
                    _ => None,
                }
                .ok_or_else(|| IpcError::not_found("该条目未配置动态验证码（TOTP）"))?;

                let raw_bytes = Zeroizing::new(
                    session
                        .cold
                        .get(&totp_ref.cold_blob_id)
                        .map_err(IpcError::storage)?,
                );
                let totp_secret = Zeroizing::new(
                    String::from_utf8(raw_bytes.to_vec())
                        .map_err(|_| IpcError::storage("TOTP 密钥冷块不是有效的 UTF-8 文本"))?,
                );
                let code = totp::derive_totp_sha1_6(&totp_secret, now_secs)?;
                let remaining = 30 - (now_secs % 30);
                if let Some(cb) = clipboard_override {
                    clipboard::write_private(cb, &code)
                        .map_err(|e| IpcError::storage(format!("写入剪贴板失败：{e}")))?;
                } else {
                    clipboard::copy_private(&code, QUICK_ACCESS_CLIPBOARD_TTL_SECS)
                        .map_err(|e| IpcError::storage(format!("写入隐私剪贴板失败：{e}")))?;
                }
                let _ = repo::record_usage_event(
                    &session.db,
                    &RecordUsageEventRequest {
                        action: Some(UsageAction::PrivateCopy),
                        kind: Some(UsageKind::OtpCopy),
                        target_entity_id: entity.id.clone(),
                        target_field: Some("totp_secret".to_string()),
                        platform_id: None,
                        group_id: entity.group_ids.first().cloned(),
                        context: UsageContext::Vault,
                        occurred_at: None,
                        session_id: None,
                        detail: Some("quick_access_totp".to_string()),
                    },
                );
                Ok(QuickAccessCopyResultDto {
                    ok: true,
                    action: "totp_copied".to_string(),
                    ttl_secs: QUICK_ACCESS_CLIPBOARD_TTL_SECS,
                    remaining_secs: Some(remaining),
                    pointer: None,
                    message: format!("6 位动态验证码已复制（剩余 {remaining} 秒有效）"),
                })
            }
        }
    })
}

pub fn totp_preview_status(
    runtime: &VaultRuntime,
    entity_id: &str,
) -> Result<QuickAccessTotpPreviewDto, IpcError> {
    if runtime.is_locked() {
        return Err(IpcError::crypto_locked("金库已锁定"));
    }
    let has_totp = runtime.with_session(|session| {
        let detail = repo::get_entity(&session.db, entity_id)?;
        Ok(match &detail.entity.attributes {
            EntityAttributes::PlatformAccount(acct) => acct.totp_secret_ref.is_some(),
            _ => false,
        })
    })?;
    if !has_totp {
        return Err(IpcError::not_found("该条目未配置动态验证码"));
    }
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let remaining = 30 - (now_secs % 30);
    Ok(QuickAccessTotpPreviewDto {
        entity_id: entity_id.to_string(),
        masked_code: "••• •••".to_string(),
        remaining_secs: remaining,
        period_secs: 30,
    })
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::commands_ch02::{set_masking_mode_inner, V6MaskingMode};
    use crate::core::clipboard::{ClipboardBackend, ClipboardError};
    use crate::core::entities::{
        ChangeSource, PlatformAccountAttributes, SecretKind, SecretRef,
    };
    use crate::core::storage::keys::VaultKeys;
    use crate::ipc::UpsertEntityRequest;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};

    struct TempDirGuard(PathBuf);
    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn temp_vault_dir() -> TempDirGuard {
        static SEQ: AtomicU64 = AtomicU64::new(1);
        let dir = std::env::temp_dir().join(format!(
            "av_qa_test_{}_{}",
            std::process::id(),
            SEQ.fetch_add(1, AtomicOrdering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        TempDirGuard(dir)
    }

    struct MockClipboard(Mutex<Option<String>>);
    impl MockClipboard {
        fn new() -> Self {
            Self(Mutex::new(None))
        }
        fn get(&self) -> Option<String> {
            self.0.lock().unwrap().clone()
        }
    }
    impl ClipboardBackend for MockClipboard {
        fn write_private_text(&self, text: &str) -> Result<(), ClipboardError> {
            *self.0.lock().unwrap() = Some(text.to_string());
            Ok(())
        }
        fn read_text(&self) -> Result<Option<Zeroizing<String>>, ClipboardError> {
            Ok(self.0.lock().unwrap().clone().map(Zeroizing::new))
        }
        fn clear(&self) -> Result<(), ClipboardError> {
            *self.0.lock().unwrap() = None;
            Ok(())
        }
    }

    fn create_account(
        rt: &VaultRuntime,
        title: &str,
        url: &str,
        user: &str,
        pw: &str,
        totp_b32: Option<&str>,
    ) -> String {
        rt.with_session(|s| {
            let pw_blob = s.cold.put(pw.as_bytes(), Some("text/plain")).unwrap();
            let totp_ref = totp_b32.map(|sec| {
                let tb = s.cold.put(sec.as_bytes(), Some("text/plain")).unwrap();
                SecretRef {
                    kind: SecretKind::TotpSecret,
                    cold_blob_id: tb.blob_id,
                    hint: None,
                }
            });
            let acct: PlatformAccountAttributes = serde_json::from_value(serde_json::json!({
                "platform_name": title,
                "service_type": "social_custom",
                "login_url": url,
                "handle": user,
                "password_ref": {
                    "kind": "password",
                    "cold_blob_id": pw_blob.blob_id,
                    "hint": null
                },
                "totp_secret_ref": totp_ref
            }))
            .unwrap();
            let entity = repo::upsert_entity(
                &s.db,
                &s.cold,
                &UpsertEntityRequest {
                    id: None,
                    display_name: title.to_string(),
                    region_code: None,
                    group_ids: Vec::new(),
                    status: None,
                    tags: Vec::new(),
                    attributes: EntityAttributes::PlatformAccount(acct),
                    change_source: Some(ChangeSource::ManualEdit),
                    note: None,
                },
            )?;
            Ok(entity.id)
        })
        .unwrap()
    }

    #[test]
    fn parse_hotkey_validates_and_normalizes() {
        let p = parse_hotkey("ctrl + shift + space").expect("valid");
        assert_eq!(p.canonical, "Ctrl+Shift+Space");
        assert_eq!(p.vk, 0x20);
        assert!(parse_hotkey("Space").is_err());
        assert!(parse_hotkey("Ctrl+UnknownKey").is_err());
    }

    #[test]
    fn search_ranks_domain_and_usage_with_zero_plaintext() {
        let _ = set_masking_mode_inner(V6MaskingMode::Balanced);
        let dir = temp_vault_dir();
        let keys = VaultKeys::load_or_create_dev(&dir.0).unwrap();
        let rt = VaultRuntime::open_dev(&dir.0, keys).unwrap();

        let gh_id = create_account(
            &rt,
            "GitHub Main",
            "https://github.com/login",
            "octocat@github.com",
            "SuperSecretGH!99",
            Some("JBSWY3DPEHPK3PXP"),
        );
        let _ = create_account(
            &rt,
            "Stripe Dashboard",
            "https://dashboard.stripe.com",
            "billing@acme.io",
            "StripeSecret!88",
            None,
        );

        let hits = search_quick_access(&rt, "github.com", Some(5)).unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].entity_id, gh_id);
        assert!(hits[0].has_totp);
        assert!(hits[0].has_password);
        let serialized = serde_json::to_string(&hits).unwrap();
        assert!(!serialized.contains("SuperSecretGH!99"));
        assert!(!serialized.contains("JBSWY3DPEHPK3PXP"));

        let cb = MockClipboard::new();
        let pw_res = copy_quick_access_item(&rt, &gh_id, QuickAccessCopyKind::Password, Some(&cb))
            .unwrap();
        assert_eq!(pw_res.action, "password_copied");
        assert_eq!(cb.get().as_deref(), Some("SuperSecretGH!99"));

        let totp_res =
            copy_quick_access_item(&rt, &gh_id, QuickAccessCopyKind::Totp, Some(&cb)).unwrap();
        assert_eq!(totp_res.action, "totp_copied");
        assert_eq!(cb.get().unwrap().len(), 6);

        let ptr_res =
            copy_quick_access_item(&rt, &gh_id, QuickAccessCopyKind::AvPointer, Some(&cb))
                .unwrap();
        assert_eq!(ptr_res.action, "pointer_copied");
        assert_eq!(
            cb.get().as_deref(),
            Some(format!("av://entity/{gh_id}/password").as_str())
        );
    }

    #[test]
    fn full_mask_and_lock_block_copy_and_never_leak_raw_enum() {
        let _ = set_masking_mode_inner(V6MaskingMode::Full);
        let dir = temp_vault_dir();
        let keys = VaultKeys::load_or_create_dev(&dir.0).unwrap();
        let rt = VaultRuntime::open_dev(&dir.0, keys).unwrap();

        let id = create_account(
            &rt,
            "Linear",
            "https://linear.app",
            "alice@acme.io",
            "SecretLinear123",
            None,
        );

        let state = get_quick_access_state(&rt);
        assert_eq!(state.status, QuickAccessStatus::FullMask);
        assert!(!state.status_message.contains("PRIVACY_MASK_BLOCKED"));

        let cb = MockClipboard::new();
        let err = copy_quick_access_item(&rt, &id, QuickAccessCopyKind::Password, Some(&cb))
            .expect_err("full mask must block copy");
        assert!(!err.message.contains("PRIVACY_MASK_BLOCKED"));
        assert!(cb.get().is_none());

        rt.lock();
        on_vault_locked_or_full_mask();
        let locked_state = get_quick_access_state(&rt);
        assert_eq!(locked_state.status, QuickAccessStatus::Locked);
    }

    #[test]
    fn hotkey_listener_reuse_only_for_live_unchanged_conflict_free_registration() {
        assert!(should_reuse_hotkey_listener(true, true, false));
        assert!(!should_reuse_hotkey_listener(false, true, false));
        assert!(!should_reuse_hotkey_listener(true, false, false));
        assert!(!should_reuse_hotkey_listener(true, true, true));
    }

    #[test]
    fn saved_hotkey_is_restored_after_reopen_and_missing_meta_falls_back_silently() {
        let dir = temp_vault_dir();
        let keys = VaultKeys::load_or_create_dev(&dir.0).unwrap();
        let rt = VaultRuntime::open_dev(&dir.0, keys).unwrap();
        let initial = current_hotkey_string();
        assert_eq!(load_saved_hotkey(&rt), initial);

        let saved = save_hotkey(&rt, "ctrl + alt + k").unwrap();
        assert_eq!(saved, "Ctrl+Alt+K");
        assert_eq!(current_hotkey_string(), "Ctrl+Alt+K");
        assert_eq!(load_saved_hotkey(&rt), "Ctrl+Alt+K");
        drop(rt);

        let keys2 = VaultKeys::load_or_create_dev(&dir.0).unwrap();
        let rt2 = VaultRuntime::open_dev(&dir.0, keys2).unwrap();
        assert_eq!(load_saved_hotkey(&rt2), "Ctrl+Alt+K");
        rt2.lock();
        assert_eq!(load_saved_hotkey(&rt2), "Ctrl+Alt+K");
    }

    struct FakeHotkeyListener {
        hotkey: String,
        stop_tx: std::sync::mpsc::Sender<()>,
        handle: std::thread::JoinHandle<()>,
    }

    fn spawn_fake_listener(
        hotkey: &str,
        live: &Arc<std::sync::atomic::AtomicUsize>,
        spawns: &Arc<std::sync::atomic::AtomicUsize>,
    ) -> FakeHotkeyListener {
        live.fetch_add(1, Ordering::SeqCst);
        spawns.fetch_add(1, Ordering::SeqCst);
        // 放大判定与安装之间的窗口：无控制锁时并发调用会双派生。
        std::thread::sleep(std::time::Duration::from_millis(5));
        let (stop_tx, rx) = std::sync::mpsc::channel::<()>();
        let live_clone = Arc::clone(live);
        let handle = std::thread::spawn(move || {
            let _: Result<(), ()> = rx.recv().map_err(|_| ());
            live_clone.fetch_sub(1, Ordering::SeqCst);
        });
        FakeHotkeyListener {
            hotkey: hotkey.to_string(),
            stop_tx,
            handle,
        }
    }

    fn stop_fake_listener(listener: FakeHotkeyListener) {
        let _ = listener.stop_tx.send(());
        let _ = listener.handle.join();
    }

    #[test]
    fn concurrent_hotkey_transitions_install_only_one_listener_and_clean_up() {
        use std::sync::atomic::AtomicUsize;
        use std::sync::Barrier;

        // 同 hotkey：并发两次只允许派生一个监听线程，另一个必须复用。
        for _ in 0..8 {
            let active: Arc<Mutex<Option<FakeHotkeyListener>>> = Arc::new(Mutex::new(None));
            let live = Arc::new(AtomicUsize::new(0));
            let spawns = Arc::new(AtomicUsize::new(0));
            let commits = Arc::new(AtomicUsize::new(0));
            let barrier = Arc::new(Barrier::new(2));
            let mut workers = Vec::new();
            for _ in 0..2 {
                let active = Arc::clone(&active);
                let live = Arc::clone(&live);
                let spawns = Arc::clone(&spawns);
                let commits = Arc::clone(&commits);
                let barrier = Arc::clone(&barrier);
                workers.push(std::thread::spawn(move || {
                    barrier.wait();
                    let hotkey = "Ctrl+Shift+Space";
                    with_hotkey_listener_slot(
                        &active,
                        |existing| {
                            existing.hotkey == hotkey && !existing.handle.is_finished()
                        },
                        stop_fake_listener,
                        || {
                            commits.fetch_add(1, Ordering::SeqCst);
                        },
                        || Ok::<_, ()>(spawn_fake_listener(hotkey, &live, &spawns)),
                    )
                    .unwrap()
                }));
            }
            for worker in workers {
                let _ = worker.join().unwrap();
            }
            assert_eq!(live.load(Ordering::SeqCst), 1);
            assert_eq!(spawns.load(Ordering::SeqCst), 1);
            assert_eq!(commits.load(Ordering::SeqCst), 2);
            let final_listener = active
                .lock()
                .unwrap()
                .take()
                .expect("one active listener");
            stop_fake_listener(final_listener);
            assert_eq!(live.load(Ordering::SeqCst), 0);
            assert!(active.lock().unwrap().is_none());
        }

        // 不同 hotkey：串行替换，最终仅一个活跃，旧监听全部 stop/join 清理。
        for _ in 0..8 {
            let active: Arc<Mutex<Option<FakeHotkeyListener>>> = Arc::new(Mutex::new(None));
            let live = Arc::new(AtomicUsize::new(0));
            let spawns = Arc::new(AtomicUsize::new(0));
            let commits = Arc::new(AtomicUsize::new(0));
            let barrier = Arc::new(Barrier::new(2));
            let mut workers = Vec::new();
            for hotkey in ["Ctrl+Alt+K", "Ctrl+Alt+J"] {
                let active = Arc::clone(&active);
                let live = Arc::clone(&live);
                let spawns = Arc::clone(&spawns);
                let commits = Arc::clone(&commits);
                let barrier = Arc::clone(&barrier);
                workers.push(std::thread::spawn(move || {
                    barrier.wait();
                    with_hotkey_listener_slot(
                        &active,
                        |existing| {
                            existing.hotkey == hotkey && !existing.handle.is_finished()
                        },
                        stop_fake_listener,
                        || {
                            commits.fetch_add(1, Ordering::SeqCst);
                        },
                        || Ok::<_, ()>(spawn_fake_listener(hotkey, &live, &spawns)),
                    )
                    .unwrap()
                }));
            }
            for worker in workers {
                let _ = worker.join().unwrap();
            }
            assert_eq!(live.load(Ordering::SeqCst), 1);
            assert_eq!(spawns.load(Ordering::SeqCst), 2);
            assert_eq!(commits.load(Ordering::SeqCst), 2);
            let final_listener = active
                .lock()
                .unwrap()
                .take()
                .expect("one final listener");
            stop_fake_listener(final_listener);
            assert_eq!(live.load(Ordering::SeqCst), 0);
            assert!(active.lock().unwrap().is_none());
        }
    }
}
