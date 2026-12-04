/*
 * Copyright 2026 Julien Bombled
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

use crate::{
    DesktopWindowCommand, TrayBalloon, TrayBalloonLevel, TrayStatusSnapshot, TRAY_PAUSE_SECS,
};
use parking_lot::Mutex;
use routeward_core::i18n::I18nRegistry;
use std::cell::{Cell, RefCell};
use std::ffi::OsStr;
use std::iter::once;
use std::os::windows::ffi::OsStrExt;
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicBool, AtomicIsize, Ordering};
use std::sync::{mpsc, Arc};
use std::thread::JoinHandle;
use windows_sys::Win32::Foundation::{FILETIME, HWND, LPARAM, LRESULT, POINT, SYSTEMTIME, WPARAM};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::System::Time::{FileTimeToSystemTime, SystemTimeToTzSpecificLocalTime};
use windows_sys::Win32::UI::Shell::{
    Shell_NotifyIconW, NIF_ICON, NIF_INFO, NIF_MESSAGE, NIF_SHOWTIP, NIF_TIP, NIIF_INFO,
    NIIF_WARNING, NIM_ADD, NIM_DELETE, NIM_MODIFY, NIM_SETVERSION, NIN_BALLOONUSERCLICK,
    NIN_SELECT, NOTIFYICONDATAW, NOTIFYICON_VERSION_4,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    AppendMenuW, CreateIcon, CreatePopupMenu, CreateWindowExW, DefWindowProcW, DestroyIcon,
    DestroyMenu, DestroyWindow, DispatchMessageW, EndMenu, GetCursorPos, GetMessageW, KillTimer,
    LoadIconW, PostMessageW, PostQuitMessage, RegisterClassW, RegisterWindowMessageW,
    SetForegroundWindow, SetMenuDefaultItem, SetTimer, TrackPopupMenu, TranslateMessage,
    CREATESTRUCTW, GWLP_USERDATA, HICON, IDI_APPLICATION, MF_CHECKED, MF_GRAYED, MF_SEPARATOR,
    MF_STRING, MSG, TPM_NONOTIFY, TPM_RETURNCMD, TPM_RIGHTBUTTON, WM_APP, WM_CONTEXTMENU,
    WM_CREATE, WM_DESTROY, WM_LBUTTONDBLCLK, WM_NCCREATE, WM_NULL, WM_RBUTTONUP, WM_TIMER,
    WNDCLASSW, WS_OVERLAPPED,
};

const TRAY_ICON_UID: u32 = 1;
const TRAY_RES_ICON_ID: usize = 1;
const TRAY_ICON_DIM: usize = 32;
const EMBEDDED_TRAY_RGBA: &[u8] = include_bytes!("../../../assets/branding/routeward-32.rgba");
const NIN_KEYSELECT_FALLBACK: u32 = NIN_SELECT + 1;
const WM_APP_TRAY_CALLBACK: u32 = WM_APP + 1;
const WM_APP_TRAY_SYNC: u32 = WM_APP + 2;
const WM_APP_TRAY_QUIT: u32 = WM_APP + 3;
const WM_APP_TRAY_ALERT: u32 = WM_APP + 4;
/// Timer that retries the icon registration while the shell refuses it (no taskbar yet).
const TRAY_RETRY_TIMER_ID: usize = 1;
/// Delay between two registration attempts.
const TRAY_REGISTER_RETRY_INTERVAL_MS: u32 = 5000;
/// Retries after the first failure before giving up (a later `TaskbarCreated` starts over).
const TRAY_REGISTER_MAX_RETRIES: u32 = 12;

const IDM_STATUS: u32 = 1000;
const IDM_SHOW: u32 = 1001;
const IDM_TOGGLE: u32 = 1002;
const IDM_QUIT: u32 = 1003;
const IDM_PAUSE_15M: u32 = 1004;
const IDM_PROFILE_BASE: u32 = 2000;
const MAX_TRAY_PROFILES: usize = 20;
/// Seconds between 1601-01-01 (FILETIME epoch) and 1970-01-01 (Unix epoch).
const FILETIME_UNIX_EPOCH_OFFSET_SECS: u64 = 11_644_473_600;
/// FILETIME ticks (100 ns) per second and per millisecond.
const FILETIME_TICKS_PER_SEC: u64 = 10_000_000;
const FILETIME_TICKS_PER_MS: u64 = 10_000;
const MILLIS_PER_SEC: u64 = 1000;
/// Placeholder of the time in the "paused until" status text.
const TIME_PLACEHOLDER: &str = "{time}";

fn to_wide_null(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(once(0)).collect()
}

fn encode_utf16_fixed<const N: usize>(text: &str, out: &mut [u16; N]) {
    out.fill(0);
    let mut idx = 0usize;
    for ch in text.chars() {
        let mut buf = [0u16; 2];
        let encoded = ch.encode_utf16(&mut buf);
        if idx + encoded.len() >= out.len() {
            break;
        }
        for &unit in encoded.iter() {
            out[idx] = unit;
            idx += 1;
        }
    }
    if idx < out.len() {
        out[idx] = 0;
    }
}

pub fn encode_utf16_tip_truncated(text: &str, out: &mut [u16; 128]) {
    encode_utf16_fixed(text, out);
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrayVisualState {
    Protected,
    Paused,
    Offline,
}

pub fn visual_state_from_snapshot(snapshot: &TrayStatusSnapshot) -> TrayVisualState {
    if !snapshot.daemon_connected {
        TrayVisualState::Offline
    } else if snapshot.running {
        TrayVisualState::Protected
    } else {
        TrayVisualState::Paused
    }
}

/// Stamps a colored status dot badge onto the bottom-right corner of the 32x32 RGBA icon.
pub fn build_status_rgba(base_rgba: &[u8], state: TrayVisualState) -> Vec<u8> {
    let mut rgba = base_rgba.to_vec();
    if rgba.len() != TRAY_ICON_DIM * TRAY_ICON_DIM * 4 {
        return rgba;
    }
    let fill: [u8; 4] = match state {
        TrayVisualState::Protected => [0x50, 0xFA, 0x7B, 0xFF],
        TrayVisualState::Paused => [0xFF, 0xB8, 0x6C, 0xFF],
        TrayVisualState::Offline => [0x88, 0x8E, 0x9F, 0xFF],
    };
    let ring: [u8; 4] = [0x1E, 0x20, 0x2A, 0xFF];
    let cx = 24.5_f32;
    let cy = 24.5_f32;
    let inner_r2 = 5.2_f32 * 5.2_f32;
    let outer_r2 = 6.8_f32 * 6.8_f32;

    for y in 16..TRAY_ICON_DIM {
        for x in 16..TRAY_ICON_DIM {
            let dx = x as f32 - cx;
            let dy = y as f32 - cy;
            let d2 = dx * dx + dy * dy;
            let offset = (y * TRAY_ICON_DIM + x) * 4;
            if d2 <= inner_r2 {
                rgba[offset..offset + 4].copy_from_slice(&fill);
            } else if d2 <= outer_r2 {
                rgba[offset..offset + 4].copy_from_slice(&ring);
            }
        }
    }
    rgba
}

unsafe fn create_hicon_from_rgba(rgba: &[u8]) -> Option<HICON> {
    if rgba.len() != TRAY_ICON_DIM * TRAY_ICON_DIM * 4 {
        return None;
    }
    let mut bgra = Vec::with_capacity(rgba.len());
    for px in rgba.as_chunks::<4>().0 {
        bgra.push(px[2]);
        bgra.push(px[1]);
        bgra.push(px[0]);
        bgra.push(px[3]);
    }
    let and_mask = [0u8; (TRAY_ICON_DIM * TRAY_ICON_DIM) / 8];
    let icon = CreateIcon(
        null_mut(),
        TRAY_ICON_DIM as i32,
        TRAY_ICON_DIM as i32,
        1,
        32,
        and_mask.as_ptr(),
        bgra.as_ptr(),
    );
    if icon.is_null() {
        None
    } else {
        Some(icon)
    }
}

pub struct TrayMenuLabels {
    pub tooltip: String,
    pub status_line: String,
    pub open_app: String,
    pub toggle_engine: String,
    pub toggle_enabled: bool,
    pub pause_15m: String,
    pub pause_15m_enabled: bool,
    pub quit_app: String,
}

const TRAY_KEY_STATUS_OFFLINE: &str = "tray.status.offline";
const TRAY_KEY_STATUS_PROTECTED: &str = "tray.status.protected";
const TRAY_KEY_STATUS_PAUSED: &str = "tray.status.paused";
const TRAY_KEY_STATUS_PAUSED_UNTIL: &str = "tray.status.paused_until";
const TRAY_KEY_MENU_PAUSE: &str = "tray.menu.pause";
const TRAY_KEY_MENU_PAUSE_15M: &str = "tray.menu.pause_15m";
const TRAY_KEY_MENU_ENABLE: &str = "tray.menu.enable";
const TRAY_KEY_MENU_RESUME_NOW: &str = "tray.menu.resume_now";
const TRAY_KEY_MENU_START_SERVICE: &str = "tray.menu.start_service";
const TRAY_KEY_MENU_OPEN: &str = "tray.menu.open";
const TRAY_KEY_MENU_QUIT: &str = "tray.menu.quit";

/// Local time of day (`HH:MM`) of a Unix timestamp in milliseconds; UTC when the time zone
/// conversion is unavailable.
pub fn format_local_time_of_day(epoch_ms: u64) -> String {
    let Some(ticks) = (epoch_ms / MILLIS_PER_SEC)
        .checked_add(FILETIME_UNIX_EPOCH_OFFSET_SECS)
        .and_then(|secs| secs.checked_mul(FILETIME_TICKS_PER_SEC))
        .and_then(|base| {
            (epoch_ms % MILLIS_PER_SEC)
                .checked_mul(FILETIME_TICKS_PER_MS)
                .and_then(|rem| base.checked_add(rem))
        })
    else {
        return String::new();
    };
    let file_time = FILETIME {
        dwLowDateTime: ticks as u32,
        dwHighDateTime: (ticks >> 32) as u32,
    };
    // SAFETY: both SYSTEMTIME values are plain output structs; the null time zone means "the
    // current time zone of the user".
    unsafe {
        let mut utc: SYSTEMTIME = std::mem::zeroed();
        let mut local: SYSTEMTIME = std::mem::zeroed();
        if FileTimeToSystemTime(&file_time, &mut utc) == 0 {
            return String::new();
        }
        if SystemTimeToTzSpecificLocalTime(null(), &utc, &mut local) == 0 {
            local = utc;
        }
        format!("{:02}:{:02}", local.wHour, local.wMinute)
    }
}

/// Builds the tray tooltip and menu labels from the shared locale files for the snapshot locale.
pub fn build_tray_labels(snapshot: &TrayStatusSnapshot) -> TrayMenuLabels {
    build_tray_labels_with(snapshot, &format_local_time_of_day)
}

/// [`build_tray_labels`] with the clock formatting injected (so tests do not depend on the time
/// zone of the machine).
pub fn build_tray_labels_with(
    snapshot: &TrayStatusSnapshot,
    format_time: &dyn Fn(u64) -> String,
) -> TrayMenuLabels {
    let i18n = I18nRegistry::new(snapshot.locale.trim());
    // A pending timed pause only matters while protection is off.
    let paused_until = snapshot
        .paused_until_epoch_ms
        .filter(|_| snapshot.daemon_connected && !snapshot.running);
    let status_line = match paused_until {
        Some(deadline) => i18n
            .t(TRAY_KEY_STATUS_PAUSED_UNTIL)
            .replace(TIME_PLACEHOLDER, &format_time(deadline)),
        None if !snapshot.daemon_connected => i18n.t(TRAY_KEY_STATUS_OFFLINE),
        None if snapshot.running => i18n.t(TRAY_KEY_STATUS_PROTECTED),
        None => i18n.t(TRAY_KEY_STATUS_PAUSED),
    };
    let toggle_key = if !snapshot.daemon_connected {
        TRAY_KEY_MENU_START_SERVICE
    } else if snapshot.running {
        TRAY_KEY_MENU_PAUSE
    } else if paused_until.is_some() {
        TRAY_KEY_MENU_RESUME_NOW
    } else {
        TRAY_KEY_MENU_ENABLE
    };
    TrayMenuLabels {
        tooltip: status_line.clone(),
        status_line,
        open_app: i18n.t(TRAY_KEY_MENU_OPEN),
        toggle_engine: i18n.t(toggle_key),
        toggle_enabled: true,
        pause_15m: i18n.t(TRAY_KEY_MENU_PAUSE_15M),
        pause_15m_enabled: snapshot.daemon_connected && snapshot.running,
        quit_app: i18n.t(TRAY_KEY_MENU_QUIT),
    }
}

struct TrayStatusIcons {
    protected: Option<HICON>,
    paused: Option<HICON>,
    offline: Option<HICON>,
    fallback: HICON,
}

impl TrayStatusIcons {
    fn for_state(&self, state: TrayVisualState) -> HICON {
        match state {
            TrayVisualState::Protected => self.protected.unwrap_or(self.fallback),
            TrayVisualState::Paused => self.paused.unwrap_or(self.fallback),
            TrayVisualState::Offline => self.offline.unwrap_or(self.fallback),
        }
    }

    unsafe fn destroy_owned(&self) {
        if let Some(icon) = self.protected {
            DestroyIcon(icon);
        }
        if let Some(icon) = self.paused {
            DestroyIcon(icon);
        }
        if let Some(icon) = self.offline {
            DestroyIcon(icon);
        }
    }
}

struct TrayWindowState {
    snapshot: Arc<Mutex<TrayStatusSnapshot>>,
    pending_alert: Arc<Mutex<Option<TrayBalloon>>>,
    command_cb: Arc<dyn Fn(DesktopWindowCommand) + Send + Sync>,
    taskbar_created_msg: u32,
    icons: TrayStatusIcons,
    nid: RefCell<NOTIFYICONDATAW>,
    /// True while the icon is registered with the shell; read live by the event loop.
    ready: Arc<AtomicBool>,
    /// Retries done since the last failed registration.
    retry_attempts: Cell<u32>,
}

impl TrayWindowState {
    fn update_tooltip_from_snapshot(&self) {
        let snap = self.snapshot.lock().clone();
        let labels = build_tray_labels(&snap);
        let visual_state = visual_state_from_snapshot(&snap);
        // Copy NOTIFYICONDATAW by value and drop the RefCell borrow before calling
        // Shell_NotifyIconW: synchronous Shell IPC can re-entrantly dispatch into WNDPROC.
        let nid_copy = {
            let mut nid = self.nid.borrow_mut();
            encode_utf16_tip_truncated(&labels.tooltip, &mut nid.szTip);
            nid.hIcon = self.icons.for_state(visual_state);
            nid.uFlags = NIF_ICON | NIF_TIP | NIF_SHOWTIP;
            *nid
        };
        unsafe {
            Shell_NotifyIconW(NIM_MODIFY, &nid_copy);
        }
    }

    fn show_pending_alert(&self) {
        let Some(balloon) = self.pending_alert.lock().take() else {
            return;
        };
        let nid_copy = {
            let mut nid = self.nid.borrow_mut();
            encode_utf16_fixed(&balloon.title, &mut nid.szInfoTitle);
            encode_utf16_fixed(&balloon.body, &mut nid.szInfo);
            nid.dwInfoFlags = match balloon.level {
                TrayBalloonLevel::Info => NIIF_INFO,
                TrayBalloonLevel::Warning => NIIF_WARNING,
            };
            nid.uFlags = NIF_INFO;
            *nid
        };
        unsafe {
            Shell_NotifyIconW(NIM_MODIFY, &nid_copy);
        }
    }

    fn register_icon(&self) -> bool {
        let snap = self.snapshot.lock().clone();
        let labels = build_tray_labels(&snap);
        let visual_state = visual_state_from_snapshot(&snap);
        let nid_add = {
            let mut nid = self.nid.borrow_mut();
            encode_utf16_tip_truncated(&labels.tooltip, &mut nid.szTip);
            nid.hIcon = self.icons.for_state(visual_state);
            nid.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP | NIF_SHOWTIP;
            *nid
        };
        // SAFETY: `nid_add` is a fully initialised NOTIFYICONDATAW owned by this call. NIM_ADD
        // fails when an icon with this UID already exists (for example after a spurious
        // TaskbarCreated), so fall back to updating that existing icon in place.
        unsafe {
            if Shell_NotifyIconW(NIM_ADD, &nid_add) == 0
                && Shell_NotifyIconW(NIM_MODIFY, &nid_add) == 0
            {
                return false;
            }
        }
        let nid_version = {
            let mut nid = self.nid.borrow_mut();
            nid.Anonymous.uVersion = NOTIFYICON_VERSION_4;
            *nid
        };
        unsafe {
            Shell_NotifyIconW(NIM_SETVERSION, &nid_version);
        }
        true
    }

    /// Registers the icon and publishes the outcome. A failure arms the retry timer; a success
    /// stops it.
    fn try_register(&self, hwnd: HWND) -> bool {
        let registered = self.register_icon();
        self.ready.store(registered, Ordering::SeqCst);
        // SAFETY: `hwnd` is the live tray window owned by the calling thread; setting a timer with
        // an existing id replaces it and killing a missing one is harmless.
        unsafe {
            if registered {
                KillTimer(hwnd, TRAY_RETRY_TIMER_ID);
            } else {
                SetTimer(
                    hwnd,
                    TRAY_RETRY_TIMER_ID,
                    TRAY_REGISTER_RETRY_INTERVAL_MS,
                    None,
                );
            }
        }
        if registered {
            // A balloon queued while the icon was missing could not be shown then.
            self.show_pending_alert();
        }
        registered
    }

    /// One tick of the retry timer: tries again, and stops after the bounded number of retries.
    fn retry_registration(&self, hwnd: HWND) {
        let attempts = self.retry_attempts.get().saturating_add(1);
        self.retry_attempts.set(attempts);
        if self.try_register(hwnd) {
            self.retry_attempts.set(0);
        } else if attempts >= TRAY_REGISTER_MAX_RETRIES {
            // SAFETY: same live window as above.
            unsafe {
                KillTimer(hwnd, TRAY_RETRY_TIMER_ID);
            }
        }
    }

    fn remove_icon(&self) {
        let nid_copy = *self.nid.borrow();
        unsafe {
            Shell_NotifyIconW(NIM_DELETE, &nid_copy);
        }
    }

    fn show_context_menu(&self, hwnd: HWND) {
        let snap = self.snapshot.lock().clone();
        let labels = build_tray_labels(&snap);

        unsafe {
            let menu = CreatePopupMenu();
            if menu.is_null() {
                return;
            }

            let status_w = to_wide_null(&labels.status_line);
            let open_w = to_wide_null(&labels.open_app);
            let toggle_w = to_wide_null(&labels.toggle_engine);
            let pause_15m_w = to_wide_null(&labels.pause_15m);
            let quit_w = to_wide_null(&labels.quit_app);

            AppendMenuW(
                menu,
                MF_STRING | MF_GRAYED,
                IDM_STATUS as usize,
                status_w.as_ptr(),
            );
            AppendMenuW(menu, MF_SEPARATOR, 0, null());
            AppendMenuW(menu, MF_STRING, IDM_SHOW as usize, open_w.as_ptr());
            let toggle_flags = if labels.toggle_enabled {
                MF_STRING
            } else {
                MF_STRING | MF_GRAYED
            };
            AppendMenuW(menu, toggle_flags, IDM_TOGGLE as usize, toggle_w.as_ptr());
            if labels.pause_15m_enabled {
                AppendMenuW(
                    menu,
                    MF_STRING,
                    IDM_PAUSE_15M as usize,
                    pause_15m_w.as_ptr(),
                );
            }
            if snap.daemon_connected && !snap.profiles.is_empty() {
                AppendMenuW(menu, MF_SEPARATOR, 0, null());
                for (idx, (pid, pname)) in snap.profiles.iter().take(MAX_TRAY_PROFILES).enumerate()
                {
                    let label_w = to_wide_null(pname);
                    let mut flags = MF_STRING;
                    if pid == &snap.active_profile_id {
                        flags |= MF_CHECKED;
                    }
                    AppendMenuW(
                        menu,
                        flags,
                        (IDM_PROFILE_BASE + idx as u32) as usize,
                        label_w.as_ptr(),
                    );
                }
            }
            AppendMenuW(menu, MF_SEPARATOR, 0, null());
            AppendMenuW(menu, MF_STRING, IDM_QUIT as usize, quit_w.as_ptr());
            SetMenuDefaultItem(menu, IDM_SHOW, 0);

            let mut pt = POINT { x: 0, y: 0 };
            GetCursorPos(&mut pt);
            SetForegroundWindow(hwnd);

            let cmd_id = TrackPopupMenu(
                menu,
                TPM_RIGHTBUTTON | TPM_NONOTIFY | TPM_RETURNCMD,
                pt.x,
                pt.y,
                0,
                hwnd,
                null(),
            ) as u32;

            PostMessageW(hwnd, WM_NULL, 0, 0);
            DestroyMenu(menu);

            match cmd_id {
                IDM_SHOW => (self.command_cb)(DesktopWindowCommand::ShowWindow),
                IDM_TOGGLE => {
                    if snap.daemon_connected {
                        (self.command_cb)(DesktopWindowCommand::ToggleEngine);
                    } else {
                        (self.command_cb)(DesktopWindowCommand::StartDaemon);
                    }
                }
                IDM_PAUSE_15M => {
                    (self.command_cb)(DesktopWindowCommand::PauseEngineSeconds(TRAY_PAUSE_SECS))
                }
                IDM_QUIT => (self.command_cb)(DesktopWindowCommand::Quit),
                id if id >= IDM_PROFILE_BASE
                    && id < IDM_PROFILE_BASE + MAX_TRAY_PROFILES as u32 =>
                {
                    let idx = (id - IDM_PROFILE_BASE) as usize;
                    (self.command_cb)(DesktopWindowCommand::SwitchProfile(idx));
                }
                _ => {}
            }
        }
    }
}

unsafe extern "system" fn tray_wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    use windows_sys::Win32::UI::WindowsAndMessaging::{GetWindowLongPtrW, SetWindowLongPtrW};

    if msg == WM_NCCREATE {
        let cs = &*(lparam as *const CREATESTRUCTW);
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, cs.lpCreateParams as isize);
        return 1;
    }

    let state_ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *const TrayWindowState;
    if state_ptr.is_null() {
        return DefWindowProcW(hwnd, msg, wparam, lparam);
    }
    let state = &*state_ptr;

    if state.taskbar_created_msg != 0 && msg == state.taskbar_created_msg {
        // The shell restarted (or appeared late): its icon area is empty, so register again.
        state.retry_attempts.set(0);
        let _ = state.try_register(hwnd);
        return 0;
    }

    match msg {
        WM_CREATE => 0,
        WM_TIMER if wparam == TRAY_RETRY_TIMER_ID => {
            state.retry_registration(hwnd);
            0
        }
        WM_APP_TRAY_SYNC => {
            state.update_tooltip_from_snapshot();
            0
        }
        WM_APP_TRAY_ALERT => {
            state.show_pending_alert();
            0
        }
        WM_APP_TRAY_QUIT => {
            EndMenu();
            state.remove_icon();
            DestroyWindow(hwnd);
            0
        }
        WM_APP_TRAY_CALLBACK => {
            let ev = (lparam as usize) & 0xFFFF;
            if ev == WM_CONTEXTMENU as usize || ev == WM_RBUTTONUP as usize {
                state.show_context_menu(hwnd);
            } else if ev == WM_LBUTTONDBLCLK as usize
                || ev == NIN_SELECT as usize
                || ev == NIN_KEYSELECT_FALLBACK as usize
                || ev == NIN_BALLOONUSERCLICK as usize
            {
                (state.command_cb)(DesktopWindowCommand::ShowWindow);
            }
            0
        }
        WM_DESTROY => {
            KillTimer(hwnd, TRAY_RETRY_TIMER_ID);
            state.remove_icon();
            state.icons.destroy_owned();
            PostQuitMessage(0);
            0
        }
        _ => DefWindowProcW(hwnd, msg, wparam, lparam),
    }
}

pub struct TrayHandle {
    ready: Arc<AtomicBool>,
    hwnd_raw: Arc<AtomicIsize>,
    snapshot: Arc<Mutex<TrayStatusSnapshot>>,
    pending_alert: Arc<Mutex<Option<TrayBalloon>>>,
    thread: Option<JoinHandle<()>>,
}

impl TrayHandle {
    pub fn spawn<F>(initial_snapshot: TrayStatusSnapshot, command_cb: F) -> Self
    where
        F: Fn(DesktopWindowCommand) + Send + Sync + 'static,
    {
        let ready = Arc::new(AtomicBool::new(false));
        let hwnd_raw = Arc::new(AtomicIsize::new(0));
        let snapshot = Arc::new(Mutex::new(initial_snapshot));
        let pending_alert = Arc::new(Mutex::new(None));
        let cb: Arc<dyn Fn(DesktopWindowCommand) + Send + Sync> = Arc::new(command_cb);

        let (init_tx, init_rx) = mpsc::sync_channel::<bool>(1);
        let ready_clone = Arc::clone(&ready);
        let hwnd_clone = Arc::clone(&hwnd_raw);
        let snap_clone = Arc::clone(&snapshot);
        let alert_clone = Arc::clone(&pending_alert);

        let thread = std::thread::Builder::new()
            .name("routeward-tray".to_string())
            .spawn(move || unsafe {
                let hinstance = GetModuleHandleW(null());
                let class_name = to_wide_null("RouteWardTrayHiddenWindowClass");
                let win_title = to_wide_null("RouteWardTray");

                let wc = WNDCLASSW {
                    style: 0,
                    lpfnWndProc: Some(tray_wnd_proc),
                    cbClsExtra: 0,
                    cbWndExtra: 0,
                    hInstance: hinstance,
                    hIcon: null_mut(),
                    hCursor: null_mut(),
                    hbrBackground: null_mut(),
                    lpszMenuName: null(),
                    lpszClassName: class_name.as_ptr(),
                };
                RegisterClassW(&wc);

                let taskbar_msg_w = to_wide_null("TaskbarCreated");
                let taskbar_created_msg = RegisterWindowMessageW(taskbar_msg_w.as_ptr());

                let mut hicon = LoadIconW(hinstance, TRAY_RES_ICON_ID as *const u16);
                if hicon.is_null() {
                    hicon = LoadIconW(null_mut(), IDI_APPLICATION);
                }

                let icons = TrayStatusIcons {
                    protected: create_hicon_from_rgba(&build_status_rgba(
                        EMBEDDED_TRAY_RGBA,
                        TrayVisualState::Protected,
                    )),
                    paused: create_hicon_from_rgba(&build_status_rgba(
                        EMBEDDED_TRAY_RGBA,
                        TrayVisualState::Paused,
                    )),
                    offline: create_hicon_from_rgba(&build_status_rgba(
                        EMBEDDED_TRAY_RGBA,
                        TrayVisualState::Offline,
                    )),
                    fallback: hicon,
                };

                let mut nid: NOTIFYICONDATAW = std::mem::zeroed();
                nid.cbSize = std::mem::size_of::<NOTIFYICONDATAW>() as u32;
                nid.uID = TRAY_ICON_UID;
                nid.uCallbackMessage = WM_APP_TRAY_CALLBACK;
                nid.hIcon = hicon;

                let state_box = Box::new(TrayWindowState {
                    snapshot: snap_clone,
                    pending_alert: alert_clone,
                    command_cb: cb,
                    taskbar_created_msg,
                    icons,
                    nid: RefCell::new(nid),
                    ready: Arc::clone(&ready_clone),
                    retry_attempts: Cell::new(0),
                });
                let state_ptr = Box::into_raw(state_box);

                let hwnd = CreateWindowExW(
                    0,
                    class_name.as_ptr(),
                    win_title.as_ptr(),
                    WS_OVERLAPPED,
                    0,
                    0,
                    0,
                    0,
                    null_mut(),
                    null_mut(),
                    hinstance,
                    state_ptr as *const _,
                );

                if hwnd.is_null() {
                    let _ = Box::from_raw(state_ptr);
                    let _ = init_tx.send(false);
                    return;
                }

                (*state_ptr).nid.borrow_mut().hWnd = hwnd;
                hwnd_clone.store(hwnd as isize, Ordering::SeqCst);
                // A failed first registration (no taskbar yet) keeps the window and the loop
                // alive: the retry timer and `TaskbarCreated` register the icon later and
                // publish `ready` then.
                let _ = (*state_ptr).try_register(hwnd);
                let _ = init_tx.send(true);

                let mut msg: MSG = std::mem::zeroed();
                while GetMessageW(&mut msg, null_mut(), 0, 0) > 0 {
                    TranslateMessage(&msg);
                    DispatchMessageW(&msg);
                }

                let _ = Box::from_raw(state_ptr);
                ready_clone.store(false, Ordering::SeqCst);
                hwnd_clone.store(0, Ordering::SeqCst);
            })
            .ok();

        // `ready` is owned by the tray thread (icon registered); this only waits for the window.
        let _ = init_rx.recv_timeout(std::time::Duration::from_secs(3));

        Self {
            ready,
            hwnd_raw,
            snapshot,
            pending_alert,
            thread,
        }
    }

    pub fn is_ready(&self) -> bool {
        self.ready.load(Ordering::SeqCst)
    }

    pub fn sync_status(&self, new_snapshot: TrayStatusSnapshot) {
        *self.snapshot.lock() = new_snapshot;
        let raw = self.hwnd_raw.load(Ordering::SeqCst);
        if raw != 0 && self.is_ready() {
            unsafe {
                PostMessageW(raw as HWND, WM_APP_TRAY_SYNC, 0, 0);
            }
        }
    }

    pub fn show_alert(&self, balloon: TrayBalloon) {
        *self.pending_alert.lock() = Some(balloon);
        let raw = self.hwnd_raw.load(Ordering::SeqCst);
        if raw != 0 && self.is_ready() {
            unsafe {
                PostMessageW(raw as HWND, WM_APP_TRAY_ALERT, 0, 0);
            }
        }
    }

    pub fn shutdown(&mut self) {
        let raw = self.hwnd_raw.load(Ordering::SeqCst);
        if raw != 0 {
            unsafe {
                PostMessageW(raw as HWND, WM_APP_TRAY_QUIT, 0, 0);
            }
        }
        if let Some(handle) = self.thread.take() {
            let _ = handle.join();
        }
        self.ready.store(false, Ordering::SeqCst);
    }
}

impl Drop for TrayHandle {
    fn drop(&mut self) {
        self.shutdown();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_utf16_tip_within_128_units_without_splitting_surrogates() {
        let mut buf = [0u16; 128];
        let long_text = format!("{}😀", "A".repeat(126));
        encode_utf16_tip_truncated(&long_text, &mut buf);
        assert_eq!(buf[126], 0);
        assert_eq!(buf[127], 0);
    }

    fn snapshot(
        daemon_connected: bool,
        running: bool,
        locale: &str,
        paused_until_epoch_ms: Option<u64>,
    ) -> TrayStatusSnapshot {
        TrayStatusSnapshot {
            daemon_connected,
            running,
            locale: locale.to_string(),
            active_profile_id: "default".to_string(),
            profiles: Vec::new(),
            paused_until_epoch_ms,
        }
    }

    fn fixed_clock(_epoch_ms: u64) -> String {
        "14:35".to_string()
    }

    #[test]
    fn tray_labels_adapt_to_locale_and_daemon_state() {
        let offline = build_tray_labels_with(&snapshot(false, false, "fr", None), &fixed_clock);
        assert!(offline.toggle_enabled);
        assert!(!offline.pause_15m_enabled);
        assert_eq!(offline.toggle_engine, "Démarrer la protection");
        assert_eq!(offline.status_line, "RouteWard - Non démarré");
        assert_eq!(offline.quit_app, "Quitter");

        let offline_en = build_tray_labels_with(&snapshot(false, false, "en", None), &fixed_clock);
        assert_eq!(offline_en.toggle_engine, "Start protection");
        assert_eq!(offline_en.status_line, "RouteWard - Not running");

        let protected_en = build_tray_labels_with(&snapshot(true, true, "en", None), &fixed_clock);
        assert!(protected_en.toggle_enabled);
        assert!(protected_en.pause_15m_enabled);
        assert_eq!(protected_en.status_line, "RouteWard - Protected");
        assert_eq!(protected_en.toggle_engine, "Turn protection off");
        assert_eq!(protected_en.pause_15m, "Pause 15 min");
        assert_eq!(protected_en.open_app, "Open RouteWard");
        assert_eq!(protected_en.quit_app, "Exit");

        let protected_fr = build_tray_labels_with(&snapshot(true, true, "fr", None), &fixed_clock);
        assert_eq!(protected_fr.status_line, "RouteWard - Protégé");
        assert_eq!(protected_fr.toggle_engine, "Désactiver la protection");
        assert_eq!(protected_fr.pause_15m, "Pause de 15 min");
        assert_eq!(protected_fr.open_app, "Ouvrir RouteWard");

        let off_en = build_tray_labels_with(&snapshot(true, false, "en", None), &fixed_clock);
        assert_eq!(off_en.status_line, "RouteWard - Protection is off");
        assert_eq!(off_en.toggle_engine, "Turn protection on");
        assert!(!off_en.pause_15m_enabled);
    }

    #[test]
    fn a_timed_pause_shows_its_end_and_offers_to_resume_now() {
        let deadline = Some(1_700_000_000_000);
        let paused_en =
            build_tray_labels_with(&snapshot(true, false, "en", deadline), &fixed_clock);
        assert_eq!(paused_en.status_line, "RouteWard - Paused until 14:35");
        assert_eq!(paused_en.toggle_engine, "Resume now");
        assert!(!paused_en.pause_15m_enabled);

        let paused_fr =
            build_tray_labels_with(&snapshot(true, false, "fr", deadline), &fixed_clock);
        assert_eq!(paused_fr.status_line, "RouteWard - En pause jusqu'à 14:35");
        assert_eq!(paused_fr.toggle_engine, "Reprendre maintenant");

        // A stale deadline never overrides a protection that runs, nor an unreachable daemon.
        let running = build_tray_labels_with(&snapshot(true, true, "en", deadline), &fixed_clock);
        assert_eq!(running.status_line, "RouteWard - Protected");
        let offline = build_tray_labels_with(&snapshot(false, false, "en", deadline), &fixed_clock);
        assert_eq!(offline.status_line, "RouteWard - Not running");
    }

    #[test]
    fn local_time_of_day_is_a_zero_padded_hour_and_minute() {
        let text = format_local_time_of_day(1_700_000_000_000);
        assert_eq!(text.len(), 5, "got {text:?}");
        assert_eq!(&text[2..3], ":");
        assert!(text[..2].parse::<u32>().is_ok_and(|hour| hour < 24));
        assert!(text[3..].parse::<u32>().is_ok_and(|minute| minute < 60));
    }

    #[test]
    fn tray_labels_never_show_jargon_to_a_beginner() {
        for locale in ["en", "fr"] {
            for (connected, running, until) in [
                (false, false, None),
                (true, true, None),
                (true, false, None),
                (true, false, Some(1_700_000_000_000)),
            ] {
                let labels = build_tray_labels_with(
                    &snapshot(connected, running, locale, until),
                    &fixed_clock,
                );
                for text in [
                    &labels.status_line,
                    &labels.toggle_engine,
                    &labels.pause_15m,
                    &labels.open_app,
                    &labels.quit_app,
                ] {
                    let lower = text.to_lowercase();
                    for jargon in ["daemon", "engine", "moteur", "service", "démon"] {
                        assert!(
                            !lower.contains(jargon),
                            "{locale}: {text:?} contains {jargon}"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn status_rgba_stamps_distinct_badge_colors_per_visual_state() {
        let protected = build_status_rgba(EMBEDDED_TRAY_RGBA, TrayVisualState::Protected);
        let paused = build_status_rgba(EMBEDDED_TRAY_RGBA, TrayVisualState::Paused);
        let offline = build_status_rgba(EMBEDDED_TRAY_RGBA, TrayVisualState::Offline);

        let center_offset = (24 * TRAY_ICON_DIM + 24) * 4;
        assert_eq!(
            &protected[center_offset..center_offset + 4],
            &[0x50, 0xFA, 0x7B, 0xFF]
        );
        assert_eq!(
            &paused[center_offset..center_offset + 4],
            &[0xFF, 0xB8, 0x6C, 0xFF]
        );
        assert_eq!(
            &offline[center_offset..center_offset + 4],
            &[0x88, 0x8E, 0x9F, 0xFF]
        );
    }
}
