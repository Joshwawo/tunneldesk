use crate::config::{ForwardRule, ReconnectPolicy, StartupOptions, TunnelProfile};
use crate::storage::{AttemptResult, HistoryFilter, HistoryPage, Storage, format_timestamp_utc};
use crate::tunnel::{MultiTunnelManager, TunnelSnapshot, TunnelState};
use crate::windows_integration::{
    SingleInstanceGuard, TrayIcon, is_start_with_windows_enabled, load_app_icon,
    register_taskbar_created_message, set_start_with_windows,
};
use std::collections::HashMap;
use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::thread;
use windows::Win32::Foundation::{HINSTANCE, HWND, LPARAM, LRESULT, POINT, WPARAM};
use windows::Win32::Graphics::Gdi::{
    COLOR_BTNFACE, CreateFontIndirectW, DeleteObject, HBRUSH, HFONT, HGDIOBJ,
};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::UI::Controls::Dialogs::{
    GetOpenFileNameW, OFN_FILEMUSTEXIST, OFN_HIDEREADONLY, OFN_NOCHANGEDIR, OPENFILENAMEW,
};
use windows::Win32::UI::Controls::{
    ICC_LISTVIEW_CLASSES, INITCOMMONCONTROLSEX, InitCommonControlsEx, LVCF_FMT, LVCF_TEXT,
    LVCF_WIDTH, LVCFMT_LEFT, LVCOLUMNW, LVIF_TEXT, LVITEMW, LVM_DELETEALLITEMS, LVM_INSERTCOLUMNW,
    LVM_INSERTITEMW, LVM_SETITEMTEXTW, LVS_REPORT, LVS_SINGLESEL,
};
use windows::Win32::UI::HiDpi::{
    DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2, SetProcessDpiAwarenessContext,
};
use windows::Win32::UI::Input::KeyboardAndMouse::EnableWindow;
use windows::Win32::UI::WindowsAndMessaging::{
    AppendMenuW, BM_GETCHECK, BM_SETCHECK, BS_AUTOCHECKBOX, BS_PUSHBUTTON, CB_ADDSTRING,
    CB_GETCURSEL, CB_RESETCONTENT, CB_SETCURSEL, CBS_DROPDOWNLIST, CREATESTRUCTW, CW_USEDEFAULT,
    CreatePopupMenu, CreateWindowExW, DefWindowProcW, DestroyMenu, DestroyWindow, DispatchMessageW,
    ES_AUTOHSCROLL, ES_MULTILINE, ES_READONLY, GWLP_USERDATA, GetCursorPos, GetMessageW,
    GetWindowLongPtrW, GetWindowTextLengthW, GetWindowTextW, HMENU, IDC_ARROW, IsDialogMessageW,
    LB_ADDSTRING, LB_GETCURSEL, LB_RESETCONTENT, LB_SETCURSEL, LBN_SELCHANGE, LBS_NOTIFY,
    LoadCursorW, MF_SEPARATOR, MF_STRING, MSG, NONCLIENTMETRICSW, PBT_APMRESUMEAUTOMATIC,
    PBT_APMRESUMESUSPEND, PostMessageW, PostQuitMessage, RegisterClassExW, SPI_GETNONCLIENTMETRICS,
    SW_HIDE, SW_RESTORE, SW_SHOW, SendMessageW, SetForegroundWindow, SetWindowLongPtrW,
    SetWindowTextW, ShowWindow, SystemParametersInfoW, TPM_BOTTOMALIGN, TPM_LEFTALIGN,
    TrackPopupMenu, TranslateMessage, WINDOW_STYLE, WM_APP, WM_CLOSE, WM_COMMAND, WM_CONTEXTMENU,
    WM_CREATE, WM_DESTROY, WM_LBUTTONDBLCLK, WM_LBUTTONUP, WM_POWERBROADCAST, WM_RBUTTONUP,
    WM_SETFONT, WNDCLASSEXW, WS_BORDER, WS_CAPTION, WS_CHILD, WS_EX_CLIENTEDGE, WS_MINIMIZEBOX,
    WS_SYSMENU, WS_TABSTOP, WS_VISIBLE, WS_VSCROLL,
};
use windows::core::{PCWSTR, PWSTR, w};

const WM_APP_TUNNEL_EVENT: u32 = WM_APP + 1;
const WM_APP_AUTO_CONNECT: u32 = WM_APP + 2;
const WM_APP_HISTORY_LOADED: u32 = WM_APP + 3;
const WM_APP_TRAY: u32 = WM_APP + 4;

const BST_CHECKED_VAL: usize = 1;
const BST_UNCHECKED_VAL: usize = 0;

const HISTORY_PAGE_SIZE: usize = 15;

// Navigation & preferences
const IDC_TAB_TUNNELS: isize = 200;
const IDC_TAB_HISTORY: isize = 201;
const IDC_CHK_START_WIN: isize = 202;
const IDC_CHK_START_MIN: isize = 203;
const IDC_BTN_EXIT: isize = 204;

// Tray menu IDs
const IDM_TRAY_SHOW: isize = 301;
const IDM_TRAY_CONNECT_ALL: isize = 302;
const IDM_TRAY_DISCONNECT_ALL: isize = 303;
const IDM_TRAY_EXIT: isize = 304;

// Tunnels view - profile list & group actions
const IDC_LIST_PROFILES: isize = 210;
const IDC_BTN_NEW: isize = 211;
const IDC_BTN_DUPLICATE: isize = 212;
const IDC_BTN_DELETE: isize = 213;
const IDC_BTN_CONNECT_ALL: isize = 214;
const IDC_BTN_DISCONNECT_ALL: isize = 215;

// Tunnels view - profile editor & actions
const IDC_EDIT_NAME: isize = 220;
const IDC_EDIT_SERVER: isize = 221;
const IDC_EDIT_SSH_PORT: isize = 222;
const IDC_EDIT_USER: isize = 223;
const IDC_COMBO_RECONNECT: isize = 224;
const IDC_EDIT_IDENTITY: isize = 225;
const IDC_BTN_BROWSE_KEY: isize = 226;
const IDC_LIST_FORWARDS: isize = 227;
const IDC_EDIT_FWD_LOCAL: isize = 228;
const IDC_EDIT_FWD_REMOTE: isize = 229;
const IDC_BTN_ADD_FWD: isize = 230;
const IDC_BTN_REMOVE_FWD: isize = 231;
const IDC_STATIC_STATUS: isize = 232;
const IDC_EDIT_ERROR: isize = 233;
const IDC_BTN_SAVE: isize = 234;
const IDC_BTN_CONNECT: isize = 235;
const IDC_BTN_DISCONNECT: isize = 236;

// History view
const IDC_HIST_PROFILE: isize = 250;
const IDC_HIST_RESULT: isize = 251;
const IDC_HIST_QUERY: isize = 252;
const IDC_HIST_MIN_DUR: isize = 253;
const IDC_BTN_HIST_FILTER: isize = 254;
const IDC_LIST_HISTORY: isize = 255;
const IDC_BTN_HIST_PREV: isize = 256;
const IDC_BTN_HIST_NEXT: isize = 257;
const IDC_BTN_HIST_REFRESH: isize = 258;
const IDC_STATIC_HIST_PAGE: isize = 259;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ActiveView {
    Tunnels,
    History,
}

struct AppControls {
    font: HFONT,
    tab_tunnels: HWND,
    tab_history: HWND,
    chk_start_win: HWND,
    chk_start_min: HWND,
    tunnels_group: Vec<HWND>,
    history_group: Vec<HWND>,

    // Tunnels controls
    list_profiles: HWND,
    btn_duplicate: HWND,
    btn_delete: HWND,
    edit_name: HWND,
    edit_server: HWND,
    edit_ssh_port: HWND,
    edit_user: HWND,
    combo_reconnect: HWND,
    edit_identity: HWND,
    btn_browse_key: HWND,
    list_forwards: HWND,
    edit_fwd_local: HWND,
    edit_fwd_remote: HWND,
    btn_add_fwd: HWND,
    btn_remove_fwd: HWND,
    static_status: HWND,
    edit_error: HWND,
    btn_save: HWND,
    btn_connect: HWND,
    btn_disconnect: HWND,

    // History controls
    hist_profile: HWND,
    hist_result: HWND,
    hist_query: HWND,
    hist_min_dur: HWND,
    list_history: HWND,
    btn_hist_prev: HWND,
    btn_hist_next: HWND,
    static_hist_page: HWND,
}

struct WindowState {
    hwnd: HWND,
    active_view: ActiveView,
    storage: Arc<Mutex<Storage>>,
    profiles: Vec<TunnelProfile>,
    selected_profile_id: Option<i64>,
    editing_forwards: Vec<ForwardRule>,
    editing_known_hosts: Option<PathBuf>,
    editing_strict: crate::config::StrictHostKeyChecking,
    editing_timeout: u16,
    snapshots: HashMap<i64, TunnelSnapshot>,
    pending_events: Arc<Mutex<Vec<TunnelSnapshot>>>,
    pending_history: Arc<Mutex<Option<Result<HistoryPage, String>>>>,
    history_page: usize,
    history_total_pages: usize,
    history_profile_ids: Vec<Option<i64>>,
    manager: Option<MultiTunnelManager>,
    tray: Option<TrayIcon>,
    restore_msg: u32,
    taskbar_created_msg: u32,
    controls: Option<AppControls>,
    initial_warning: Option<String>,
    auto_connect: bool,
}

pub fn run_app(options: StartupOptions) -> Result<(), String> {
    let Some(instance_guard) = SingleInstanceGuard::acquire_or_notify(&options.db_path)? else {
        // Another instance is already running and was notified to restore its window.
        return Ok(());
    };
    let restore_msg = instance_guard.restore_message_id();
    let taskbar_created_msg = register_taskbar_created_message();

    unsafe {
        let _ = SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
        let icc = INITCOMMONCONTROLSEX {
            dwSize: std::mem::size_of::<INITCOMMONCONTROLSEX>() as u32,
            dwICC: ICC_LISTVIEW_CLASSES,
        };
        let _ = InitCommonControlsEx(&icc);
    }

    let mut storage = Storage::open(&options.db_path)?;
    let _ = storage.mark_orphaned_attempts_interrupted();
    let _ = storage.prune_old_history();

    let start_minimized_pref = storage
        .get_setting("start_minimized")
        .ok()
        .flatten()
        .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"));
    let launch_minimized = options.start_minimized || start_minimized_pref;

    let mut profiles = storage.list_profiles()?;
    if profiles.is_empty()
        && let Some(seed) = &options.seed_profile
        && seed.validate().is_ok()
    {
        let _ = storage.save_profile(seed);
        profiles = storage.list_profiles()?;
    }

    let hinstance: HINSTANCE = unsafe { GetModuleHandleW(None) }
        .map_err(|err| format!("No se pudo obtener el módulo de aplicación: {err}"))?
        .into();

    let class_name = w!("TunnelDeskMainWindow");
    let cursor = unsafe { LoadCursorW(None, IDC_ARROW) }.unwrap_or_default();

    let wc = WNDCLASSEXW {
        cbSize: std::mem::size_of::<WNDCLASSEXW>() as u32,
        lpfnWndProc: Some(wnd_proc),
        hInstance: hinstance,
        hIcon: load_app_icon(false),
        hIconSm: load_app_icon(true),
        hCursor: cursor,
        hbrBackground: HBRUSH((COLOR_BTNFACE.0 as usize + 1) as *mut _),
        lpszClassName: class_name,
        ..Default::default()
    };

    if unsafe { RegisterClassExW(&wc) } == 0 {
        return Err("No se pudo registrar la clase de ventana Win32.".to_string());
    }

    let selected_profile_id = profiles.first().and_then(|p| p.id);
    let state = Box::new(WindowState {
        hwnd: HWND::default(),
        active_view: ActiveView::Tunnels,
        storage: Arc::new(Mutex::new(storage)),
        profiles,
        selected_profile_id,
        editing_forwards: vec![ForwardRule::default()],
        editing_known_hosts: None,
        editing_strict: crate::config::StrictHostKeyChecking::Yes,
        editing_timeout: 15,
        snapshots: HashMap::new(),
        pending_events: Arc::new(Mutex::new(Vec::new())),
        pending_history: Arc::new(Mutex::new(None)),
        history_page: 0,
        history_total_pages: 1,
        history_profile_ids: vec![None],
        manager: None,
        tray: None,
        restore_msg,
        taskbar_created_msg,
        controls: None,
        initial_warning: options.config_warning,
        auto_connect: options.auto_connect,
    });
    let state_ptr = Box::into_raw(state);

    let initial_style = if launch_minimized {
        WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX
    } else {
        WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX | WS_VISIBLE
    };

    let hwnd = unsafe {
        CreateWindowExW(
            Default::default(),
            class_name,
            w!("TunnelDesk"),
            initial_style,
            CW_USEDEFAULT,
            CW_USEDEFAULT,
            870,
            605,
            None,
            None,
            Some(hinstance),
            Some(state_ptr.cast()),
        )
    };

    let hwnd = match hwnd {
        Ok(h) => h,
        Err(err) => {
            unsafe {
                drop(Box::from_raw(state_ptr));
            }
            return Err(format!("No se pudo crear la ventana principal: {err}"));
        }
    };

    unsafe {
        let _ = ShowWindow(hwnd, if launch_minimized { SW_HIDE } else { SW_SHOW });
    }

    let mut msg = MSG::default();
    while unsafe { GetMessageW(&mut msg, None, 0, 0) }.as_bool() {
        unsafe {
            if !IsDialogMessageW(hwnd, &msg).as_bool() {
                let _ = TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
        }
    }

    drop(instance_guard);
    Ok(())
}

unsafe extern "system" fn wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    match msg {
        WM_CREATE => {
            let cs = unsafe { &*(lparam.0 as *const CREATESTRUCTW) };
            let state_ptr = cs.lpCreateParams as *mut WindowState;
            unsafe {
                SetWindowLongPtrW(hwnd, GWLP_USERDATA, state_ptr as isize);
            }
            if let Some(state) = unsafe { state_ptr.as_mut() } {
                state.hwnd = hwnd;
                initialize_window(hwnd, state);
            }
            LRESULT(0)
        }
        WM_COMMAND => {
            let control_id = (wparam.0 & 0xFFFF) as isize;
            let notify_code = ((wparam.0 >> 16) & 0xFFFF) as u32;
            if let Some(state) = get_window_state(hwnd) {
                handle_command(state, control_id, notify_code);
            }
            LRESULT(0)
        }
        WM_APP_TUNNEL_EVENT => {
            if let Some(state) = get_window_state(hwnd) {
                let events: Vec<TunnelSnapshot> = state
                    .pending_events
                    .lock()
                    .map(|mut q| std::mem::take(&mut *q))
                    .unwrap_or_default();
                for snap in events {
                    state.snapshots.insert(snap.profile_id, snap);
                }
                refresh_profiles_list(state);
                refresh_selected_status_ui(state);
                update_tray_tooltip(state);
                if state.active_view == ActiveView::History {
                    request_history_page_async(state);
                }
            }
            LRESULT(0)
        }
        WM_APP_AUTO_CONNECT => {
            if let Some(state) = get_window_state(hwnd) {
                connect_all_profiles(state);
            }
            LRESULT(0)
        }
        WM_APP_HISTORY_LOADED => {
            if let Some(state) = get_window_state(hwnd) {
                let result = state
                    .pending_history
                    .lock()
                    .ok()
                    .and_then(|mut slot| slot.take());
                if let Some(res) = result {
                    apply_history_result(state, res);
                }
            }
            LRESULT(0)
        }
        WM_APP_TRAY => {
            let event = (lparam.0 & 0xFFFF) as u32;
            match event {
                WM_LBUTTONUP | WM_LBUTTONDBLCLK => restore_main_window(hwnd),
                WM_RBUTTONUP | WM_CONTEXTMENU => show_tray_context_menu(hwnd),
                _ => {}
            }
            LRESULT(0)
        }
        WM_POWERBROADCAST => {
            let event = wparam.0 as u32;
            if (event == PBT_APMRESUMEAUTOMATIC || event == PBT_APMRESUMESUSPEND)
                && let Some(state) = get_window_state(hwnd)
                && let Some(manager) = &state.manager
            {
                manager.handle_system_resume();
            }
            LRESULT(1)
        }
        WM_CLOSE => {
            // Phase 3: closing with X hides the window to the system tray and keeps tunnels alive.
            unsafe {
                let _ = ShowWindow(hwnd, SW_HIDE);
            }
            LRESULT(0)
        }
        WM_DESTROY => {
            let ptr = unsafe { GetWindowLongPtrW(hwnd, GWLP_USERDATA) } as *mut WindowState;
            if !ptr.is_null() {
                unsafe {
                    SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
                    let mut boxed = Box::from_raw(ptr);
                    if let Some(tray) = &mut boxed.tray {
                        tray.remove();
                    }
                    if let Some(manager) = &mut boxed.manager {
                        manager.shutdown();
                    }
                    if let Some(ctrl) = &boxed.controls
                        && !ctrl.font.0.is_null()
                    {
                        let _ = DeleteObject(HGDIOBJ(ctrl.font.0));
                    }
                }
            }
            unsafe {
                PostQuitMessage(0);
            }
            LRESULT(0)
        }
        _ => {
            if let Some(state) = get_window_state(hwnd) {
                if state.restore_msg != 0 && msg == state.restore_msg {
                    restore_main_window(hwnd);
                    return LRESULT(0);
                }
                if state.taskbar_created_msg != 0 && msg == state.taskbar_created_msg {
                    let tip = build_tray_tooltip(state);
                    if let Some(tray) = &mut state.tray {
                        tray.add(&tip);
                    }
                    return LRESULT(0);
                }
            }
            unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
        }
    }
}

fn initialize_window(hwnd: HWND, state: &mut WindowState) {
    let font = create_ui_font();

    // Navigation & top bar preferences
    let tab_tunnels = create_button(hwnd, font, "Túneles", 14, 12, 100, 28, IDC_TAB_TUNNELS);
    let tab_history = create_button(hwnd, font, "Historial", 120, 12, 100, 28, IDC_TAB_HISTORY);
    let chk_start_win = create_checkbox(
        hwnd,
        font,
        "Iniciar con Windows",
        350,
        15,
        165,
        22,
        IDC_CHK_START_WIN,
    );
    let chk_start_min = create_checkbox(
        hwnd,
        font,
        "Iniciar minimizado",
        525,
        15,
        155,
        22,
        IDC_CHK_START_MIN,
    );
    let _btn_exit = create_button(hwnd, font, "Salir", 758, 12, 80, 28, IDC_BTN_EXIT);

    let start_win_checked = is_start_with_windows_enabled();
    let start_min_checked = state
        .storage
        .lock()
        .ok()
        .and_then(|db| db.get_setting("start_minimized").ok().flatten())
        .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"));
    set_checkbox(chk_start_win, start_win_checked);
    set_checkbox(chk_start_min, start_min_checked);

    let mut tunnels_group = Vec::new();
    let mut history_group = Vec::new();

    // === TUNNELS VIEW ===
    // Left column: saved profiles
    tunnels_group.push(create_label(
        hwnd,
        font,
        "Perfiles guardados:",
        14,
        52,
        220,
        20,
    ));
    let list_profiles = create_listbox(hwnd, font, 14, 74, 305, 385, IDC_LIST_PROFILES);
    tunnels_group.push(list_profiles);

    let btn_new = create_button(hwnd, font, "Nuevo", 14, 468, 96, 30, IDC_BTN_NEW);
    let btn_duplicate = create_button(hwnd, font, "Duplicar", 118, 468, 96, 30, IDC_BTN_DUPLICATE);
    let btn_delete = create_button(hwnd, font, "Eliminar", 222, 468, 97, 30, IDC_BTN_DELETE);
    let btn_connect_all = create_button(
        hwnd,
        font,
        "Conectar todos",
        14,
        506,
        148,
        32,
        IDC_BTN_CONNECT_ALL,
    );
    let btn_disconnect_all = create_button(
        hwnd,
        font,
        "Desconectar todos",
        171,
        506,
        148,
        32,
        IDC_BTN_DISCONNECT_ALL,
    );
    tunnels_group.extend([
        btn_new,
        btn_duplicate,
        btn_delete,
        btn_connect_all,
        btn_disconnect_all,
    ]);

    // Right column: selected profile form
    let lx = 338;
    let ix = 446;

    tunnels_group.push(create_label(hwnd, font, "Nombre:", lx, 54, 102, 22));
    let edit_name = create_edit(hwnd, font, "", ix, 52, 392, 24, IDC_EDIT_NAME);
    tunnels_group.push(edit_name);

    tunnels_group.push(create_label(hwnd, font, "Servidor SSH:", lx, 86, 102, 22));
    let edit_server = create_edit(hwnd, font, "", ix, 84, 258, 24, IDC_EDIT_SERVER);
    tunnels_group.push(edit_server);
    tunnels_group.push(create_label(hwnd, font, "Puerto:", 714, 86, 48, 22));
    let edit_ssh_port = create_edit(hwnd, font, "22", 764, 84, 74, 24, IDC_EDIT_SSH_PORT);
    tunnels_group.push(edit_ssh_port);

    tunnels_group.push(create_label(hwnd, font, "Usuario SSH:", lx, 118, 102, 22));
    let edit_user = create_edit(hwnd, font, "", ix, 116, 180, 24, IDC_EDIT_USER);
    tunnels_group.push(edit_user);
    tunnels_group.push(create_label(hwnd, font, "Reconexión:", 638, 118, 82, 22));
    let combo_reconnect = create_combobox(hwnd, font, 722, 116, 116, 100, IDC_COMBO_RECONNECT);
    combo_add(combo_reconnect, ReconnectPolicy::Manual.label_es());
    combo_add(combo_reconnect, ReconnectPolicy::Auto.label_es());
    combo_set_sel(combo_reconnect, 0);
    tunnels_group.push(combo_reconnect);

    tunnels_group.push(create_label(hwnd, font, "Llave privada:", lx, 150, 102, 22));
    let edit_identity = create_edit(hwnd, font, "", ix, 148, 294, 24, IDC_EDIT_IDENTITY);
    let btn_browse_key = create_button(
        hwnd,
        font,
        "Examinar...",
        746,
        147,
        92,
        26,
        IDC_BTN_BROWSE_KEY,
    );
    tunnels_group.extend([edit_identity, btn_browse_key]);

    // Forwards section
    tunnels_group.push(create_label(
        hwnd,
        font,
        "Redirecciones locales (127.0.0.1):",
        lx,
        184,
        280,
        20,
    ));
    let list_forwards = create_listbox(hwnd, font, lx, 206, 500, 92, IDC_LIST_FORWARDS);
    tunnels_group.push(list_forwards);

    tunnels_group.push(create_label(hwnd, font, "127.0.0.1:", lx, 306, 62, 22));
    let edit_fwd_local = create_edit(hwnd, font, "3000", lx + 64, 304, 62, 24, IDC_EDIT_FWD_LOCAL);
    tunnels_group.push(create_label(hwnd, font, "->", lx + 132, 306, 18, 22));
    let edit_fwd_remote = create_edit(
        hwnd,
        font,
        "127.0.0.1:3000",
        lx + 152,
        304,
        172,
        24,
        IDC_EDIT_FWD_REMOTE,
    );
    let btn_add_fwd = create_button(hwnd, font, "Añadir", lx + 332, 303, 80, 26, IDC_BTN_ADD_FWD);
    let btn_remove_fwd = create_button(
        hwnd,
        font,
        "Quitar",
        lx + 420,
        303,
        80,
        26,
        IDC_BTN_REMOVE_FWD,
    );
    tunnels_group.extend([edit_fwd_local, edit_fwd_remote, btn_add_fwd, btn_remove_fwd]);

    // Status & diagnostics
    tunnels_group.push(create_label(hwnd, font, "Estado:", lx, 344, 96, 22));
    let static_status = create_static_with_id(
        hwnd,
        font,
        TunnelState::Disconnected.label_es(),
        ix,
        344,
        392,
        22,
        IDC_STATIC_STATUS,
    );
    tunnels_group.push(static_status);

    tunnels_group.push(create_label(hwnd, font, "Último error:", lx, 374, 96, 22));
    let edit_error = create_multiline_readonly_edit(
        hwnd,
        font,
        state.initial_warning.as_deref().unwrap_or("Ninguno"),
        ix,
        374,
        392,
        102,
        IDC_EDIT_ERROR,
    );
    tunnels_group.push(edit_error);

    let btn_save = create_button(hwnd, font, "Guardar perfil", lx, 506, 148, 32, IDC_BTN_SAVE);
    let btn_connect = create_button(
        hwnd,
        font,
        "Conectar",
        lx + 162,
        506,
        162,
        32,
        IDC_BTN_CONNECT,
    );
    let btn_disconnect = create_button(
        hwnd,
        font,
        "Desconectar",
        lx + 336,
        506,
        164,
        32,
        IDC_BTN_DISCONNECT,
    );
    tunnels_group.extend([btn_save, btn_connect, btn_disconnect]);

    // === HISTORY VIEW ===
    history_group.push(create_label(hwnd, font, "Perfil:", 14, 56, 42, 22));
    let hist_profile = create_combobox(hwnd, font, 58, 52, 165, 180, IDC_HIST_PROFILE);
    history_group.push(hist_profile);

    history_group.push(create_label(hwnd, font, "Resultado:", 232, 56, 68, 22));
    let hist_result = create_combobox(hwnd, font, 302, 52, 130, 160, IDC_HIST_RESULT);
    for label in [
        "Todos",
        "Completada",
        "Fallida",
        "Cancelada",
        "Interrumpida",
    ] {
        combo_add(hist_result, label);
    }
    combo_set_sel(hist_result, 0);
    history_group.push(hist_result);

    history_group.push(create_label(hwnd, font, "Buscar:", 442, 56, 48, 22));
    let hist_query = create_edit(hwnd, font, "", 492, 52, 148, 24, IDC_HIST_QUERY);
    history_group.push(hist_query);

    history_group.push(create_label(hwnd, font, "Dur. mín (s):", 648, 56, 76, 22));
    let hist_min_dur = create_edit(hwnd, font, "", 726, 52, 42, 24, IDC_HIST_MIN_DUR);
    let btn_hist_filter =
        create_button(hwnd, font, "Filtrar", 774, 51, 64, 26, IDC_BTN_HIST_FILTER);
    history_group.extend([hist_min_dur, btn_hist_filter]);

    let list_history = create_listview(hwnd, font, 14, 88, 824, 412, IDC_LIST_HISTORY);
    setup_history_columns(list_history);
    history_group.push(list_history);

    let btn_hist_prev = create_button(hwnd, font, "Anterior", 14, 508, 100, 30, IDC_BTN_HIST_PREV);
    let btn_hist_next = create_button(
        hwnd,
        font,
        "Siguiente",
        122,
        508,
        100,
        30,
        IDC_BTN_HIST_NEXT,
    );
    let static_hist_page = create_static_with_id(
        hwnd,
        font,
        "Página 1 de 1 (0 registros)",
        236,
        514,
        360,
        22,
        IDC_STATIC_HIST_PAGE,
    );
    let btn_hist_refresh = create_button(
        hwnd,
        font,
        "Actualizar",
        738,
        508,
        100,
        30,
        IDC_BTN_HIST_REFRESH,
    );
    history_group.extend([
        btn_hist_prev,
        btn_hist_next,
        static_hist_page,
        btn_hist_refresh,
    ]);

    state.controls = Some(AppControls {
        font,
        tab_tunnels,
        tab_history,
        chk_start_win,
        chk_start_min,
        tunnels_group,
        history_group,
        list_profiles,
        btn_duplicate,
        btn_delete,
        edit_name,
        edit_server,
        edit_ssh_port,
        edit_user,
        combo_reconnect,
        edit_identity,
        btn_browse_key,
        list_forwards,
        edit_fwd_local,
        edit_fwd_remote,
        btn_add_fwd,
        btn_remove_fwd,
        static_status,
        edit_error,
        btn_save,
        btn_connect,
        btn_disconnect,
        hist_profile,
        hist_result,
        hist_query,
        hist_min_dur,
        list_history,
        btn_hist_prev,
        btn_hist_next,
        static_hist_page,
    });

    // Wire multi-profile tunnel manager with SQLite storage & Win32 PostMessageW wakeup.
    let hwnd_raw = hwnd.0 as usize;
    let queue_ref = Arc::clone(&state.pending_events);
    let manager = MultiTunnelManager::new(
        Some(Arc::clone(&state.storage)),
        Arc::new(move |snap| {
            if let Ok(mut q) = queue_ref.lock() {
                q.push(snap);
            }
            unsafe {
                let _ = PostMessageW(
                    Some(HWND(hwnd_raw as *mut _)),
                    WM_APP_TUNNEL_EVENT,
                    WPARAM(0),
                    LPARAM(0),
                );
            }
        }),
    );
    state.manager = Some(manager);
    state.tray = Some(TrayIcon::new(
        hwnd,
        WM_APP_TRAY,
        "TunnelDesk · Sin túneles activos",
    ));

    refresh_profiles_list(state);
    refresh_history_profile_combo(state);
    if let Some(first_id) = state.selected_profile_id {
        load_profile_into_editor(state, Some(first_id));
    } else {
        load_profile_into_editor(state, None);
    }
    switch_view(state, ActiveView::Tunnels);

    if state.auto_connect && !state.profiles.is_empty() {
        unsafe {
            let _ = PostMessageW(Some(hwnd), WM_APP_AUTO_CONNECT, WPARAM(0), LPARAM(0));
        }
    }
}

fn handle_command(state: &mut WindowState, control_id: isize, notify_code: u32) {
    match control_id {
        IDC_TAB_TUNNELS => switch_view(state, ActiveView::Tunnels),
        IDC_TAB_HISTORY => {
            switch_view(state, ActiveView::History);
            state.history_page = 0;
            request_history_page_async(state);
        }
        IDC_LIST_PROFILES if notify_code == LBN_SELCHANGE => {
            if let Some(ctrl) = &state.controls {
                let idx = listbox_get_sel(ctrl.list_profiles);
                if let Some(profile) = idx.and_then(|i| state.profiles.get(i)) {
                    let id = profile.id;
                    state.selected_profile_id = id;
                    load_profile_into_editor(state, id);
                }
            }
        }
        IDC_BTN_NEW => {
            state.selected_profile_id = None;
            load_profile_into_editor(state, None);
            if let Some(ctrl) = &state.controls {
                unsafe {
                    let _ = SendMessageW(
                        ctrl.list_profiles,
                        LB_SETCURSEL,
                        Some(WPARAM(usize::MAX)),
                        Some(LPARAM(0)),
                    );
                }
            }
        }
        IDC_BTN_DUPLICATE => {
            if let Some(id) = state.selected_profile_id {
                let res = state
                    .storage
                    .lock()
                    .map_err(|_| "Error al acceder a la base de datos.".to_string())
                    .and_then(|mut db| db.duplicate_profile(id));
                match res {
                    Ok(new_id) => {
                        reload_profiles_from_db(state, Some(new_id));
                    }
                    Err(err) => set_editor_error(state, &err),
                }
            }
        }
        IDC_BTN_DELETE => {
            if let Some(id) = state.selected_profile_id {
                if let Some(manager) = &state.manager {
                    manager.disconnect_or_cancel(id);
                }
                let res = state
                    .storage
                    .lock()
                    .map_err(|_| "Error al acceder a la base de datos.".to_string())
                    .and_then(|mut db| db.delete_profile(id));
                match res {
                    Ok(()) => {
                        state.snapshots.remove(&id);
                        reload_profiles_from_db(state, None);
                    }
                    Err(err) => set_editor_error(state, &err),
                }
            }
        }
        IDC_BTN_BROWSE_KEY => {
            if let Some(path) = browse_private_key_file(state.hwnd)
                && let Some(ctrl) = &state.controls
            {
                set_window_text(ctrl.edit_identity, &path.to_string_lossy());
            }
        }
        IDC_BTN_ADD_FWD => add_forward_from_inputs(state),
        IDC_BTN_REMOVE_FWD => remove_selected_forward(state),
        IDC_BTN_SAVE => {
            if let Err(err) = save_editor_profile(state) {
                set_editor_error(state, &err);
            }
        }
        IDC_BTN_CONNECT => match save_editor_profile(state) {
            Ok(profile) => {
                if let Some(manager) = &mut state.manager {
                    manager.connect(profile);
                }
            }
            Err(err) => set_editor_error(state, &err),
        },
        IDC_BTN_DISCONNECT => {
            if let Some(id) = state.selected_profile_id
                && let Some(manager) = &state.manager
            {
                manager.disconnect_or_cancel(id);
            }
        }
        IDC_BTN_CONNECT_ALL => connect_all_profiles(state),
        IDC_BTN_DISCONNECT_ALL => {
            if let Some(manager) = &state.manager {
                manager.disconnect_all();
            }
        }
        IDC_BTN_HIST_FILTER | IDC_BTN_HIST_REFRESH => {
            state.history_page = 0;
            request_history_page_async(state);
        }
        IDC_BTN_HIST_PREV if state.history_page > 0 => {
            state.history_page -= 1;
            request_history_page_async(state);
        }
        IDC_BTN_HIST_NEXT if state.history_page + 1 < state.history_total_pages => {
            state.history_page += 1;
            request_history_page_async(state);
        }
        IDC_CHK_START_WIN | IDC_CHK_START_MIN => apply_startup_preferences(state),
        IDM_TRAY_SHOW => restore_main_window(state.hwnd),
        IDM_TRAY_CONNECT_ALL => connect_all_profiles(state),
        IDM_TRAY_DISCONNECT_ALL => {
            if let Some(manager) = &state.manager {
                manager.disconnect_all();
            }
        }
        IDC_BTN_EXIT | IDM_TRAY_EXIT => exit_application(state),
        _ => {}
    }
}

fn restore_main_window(hwnd: HWND) {
    unsafe {
        let _ = ShowWindow(hwnd, SW_RESTORE);
        let _ = SetForegroundWindow(hwnd);
    }
}

fn exit_application(state: &mut WindowState) {
    if let Some(manager) = &mut state.manager {
        manager.shutdown();
    }
    if let Some(tray) = &mut state.tray {
        tray.remove();
    }
    unsafe {
        let _ = DestroyWindow(state.hwnd);
    }
}

fn show_tray_context_menu(hwnd: HWND) {
    let Ok(menu) = (unsafe { CreatePopupMenu() }) else {
        return;
    };
    let s_show = to_wide_null("Mostrar TunnelDesk");
    let s_conn = to_wide_null("Conectar todos");
    let s_disc = to_wide_null("Desconectar todos");
    let s_exit = to_wide_null("Salir");

    unsafe {
        let _ = AppendMenuW(
            menu,
            MF_STRING,
            IDM_TRAY_SHOW as usize,
            PCWSTR(s_show.as_ptr()),
        );
        let _ = AppendMenuW(
            menu,
            MF_STRING,
            IDM_TRAY_CONNECT_ALL as usize,
            PCWSTR(s_conn.as_ptr()),
        );
        let _ = AppendMenuW(
            menu,
            MF_STRING,
            IDM_TRAY_DISCONNECT_ALL as usize,
            PCWSTR(s_disc.as_ptr()),
        );
        let _ = AppendMenuW(menu, MF_SEPARATOR, 0, PCWSTR::null());
        let _ = AppendMenuW(
            menu,
            MF_STRING,
            IDM_TRAY_EXIT as usize,
            PCWSTR(s_exit.as_ptr()),
        );

        let mut pt = POINT::default();
        let _ = GetCursorPos(&mut pt);
        let _ = SetForegroundWindow(hwnd);
        let _ = TrackPopupMenu(
            menu,
            TPM_LEFTALIGN | TPM_BOTTOMALIGN,
            pt.x,
            pt.y,
            Some(0),
            hwnd,
            None,
        );
        let _ = DestroyMenu(menu);
    }
}

fn build_tray_tooltip(state: &WindowState) -> String {
    let active = state
        .snapshots
        .values()
        .filter(|s| s.state == TunnelState::Connected)
        .count();
    let reconnecting = state
        .snapshots
        .values()
        .filter(|s| s.state == TunnelState::Reconnecting)
        .count();
    if active > 0 {
        format!("TunnelDesk · {active} túnel(es) activo(s)")
    } else if reconnecting > 0 {
        format!("TunnelDesk · {reconnecting} reconectando...")
    } else {
        "TunnelDesk · Sin túneles activos".to_string()
    }
}

fn update_tray_tooltip(state: &WindowState) {
    if let Some(tray) = &state.tray {
        tray.update_tooltip(&build_tray_tooltip(state));
    }
}

fn apply_startup_preferences(state: &WindowState) {
    let Some(ctrl) = &state.controls else {
        return;
    };
    let start_win = is_checkbox_checked(ctrl.chk_start_win);
    let start_min = is_checkbox_checked(ctrl.chk_start_min);

    if let Ok(db) = state.storage.lock() {
        let _ = db.set_setting("start_with_windows", if start_win { "1" } else { "0" });
        let _ = db.set_setting("start_minimized", if start_min { "1" } else { "0" });
    }
    if let Ok(exe_path) = std::env::current_exe()
        && let Err(err) = set_start_with_windows(start_win, &exe_path, start_min)
    {
        set_editor_error(state, &err);
    }
}

fn switch_view(state: &mut WindowState, view: ActiveView) {
    state.active_view = view;
    let Some(ctrl) = &state.controls else {
        return;
    };
    let show_tunnels = if view == ActiveView::Tunnels {
        SW_SHOW
    } else {
        SW_HIDE
    };
    let show_history = if view == ActiveView::History {
        SW_SHOW
    } else {
        SW_HIDE
    };
    for &h in &ctrl.tunnels_group {
        unsafe {
            let _ = ShowWindow(h, show_tunnels);
        }
    }
    for &h in &ctrl.history_group {
        unsafe {
            let _ = ShowWindow(h, show_history);
        }
    }
    enable_window(ctrl.tab_tunnels, view != ActiveView::Tunnels);
    enable_window(ctrl.tab_history, view != ActiveView::History);
}

fn reload_profiles_from_db(state: &mut WindowState, select_id: Option<i64>) {
    if let Ok(db) = state.storage.lock()
        && let Ok(list) = db.list_profiles()
    {
        state.profiles = list;
    }
    let next_sel = select_id
        .filter(|id| state.profiles.iter().any(|p| p.id == Some(*id)))
        .or_else(|| state.profiles.first().and_then(|p| p.id));
    state.selected_profile_id = next_sel;
    refresh_profiles_list(state);
    refresh_history_profile_combo(state);
    load_profile_into_editor(state, next_sel);
}

fn refresh_profiles_list(state: &WindowState) {
    let Some(ctrl) = &state.controls else {
        return;
    };
    unsafe {
        let _ = SendMessageW(
            ctrl.list_profiles,
            LB_RESETCONTENT,
            Some(WPARAM(0)),
            Some(LPARAM(0)),
        );
    }
    let mut selected_idx: Option<usize> = None;
    for (idx, profile) in state.profiles.iter().enumerate() {
        let pid = profile.id.unwrap_or(0);
        let status = state
            .snapshots
            .get(&pid)
            .map(|s| s.state)
            .unwrap_or(TunnelState::Disconnected);
        let entry = format!(
            "[{}] {} ({})",
            status.label_es(),
            profile.name,
            profile.server_display()
        );
        listbox_add(ctrl.list_profiles, &entry);
        if profile.id == state.selected_profile_id {
            selected_idx = Some(idx);
        }
    }
    if let Some(idx) = selected_idx {
        unsafe {
            let _ = SendMessageW(
                ctrl.list_profiles,
                LB_SETCURSEL,
                Some(WPARAM(idx)),
                Some(LPARAM(0)),
            );
        }
    }
    let has_sel = state.selected_profile_id.is_some();
    enable_window(ctrl.btn_duplicate, has_sel);
    enable_window(ctrl.btn_delete, has_sel);
}

fn load_profile_into_editor(state: &mut WindowState, profile_id: Option<i64>) {
    let profile = profile_id
        .and_then(|id| state.profiles.iter().find(|p| p.id == Some(id)).cloned())
        .unwrap_or_else(|| TunnelProfile {
            name: "Nuevo perfil".to_string(),
            ..TunnelProfile::default()
        });

    state.editing_forwards = if profile.forwards.is_empty() {
        vec![ForwardRule::default()]
    } else {
        profile.forwards.clone()
    };
    state.editing_known_hosts = profile.known_hosts_file.clone();
    state.editing_strict = profile.strict_host_key_checking;
    state.editing_timeout = profile.connect_timeout_secs;

    if let Some(ctrl) = &state.controls {
        set_window_text(ctrl.edit_name, &profile.name);
        set_window_text(ctrl.edit_server, &profile.host);
        set_window_text(ctrl.edit_ssh_port, &profile.ssh_port.to_string());
        set_window_text(ctrl.edit_user, profile.user.as_deref().unwrap_or(""));
        combo_set_sel(
            ctrl.combo_reconnect,
            match profile.reconnect_policy {
                ReconnectPolicy::Manual => 0,
                ReconnectPolicy::Auto => 1,
            },
        );
        let id_text = profile
            .identity_file
            .as_ref()
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_default();
        set_window_text(ctrl.edit_identity, &id_text);
    }

    refresh_forwards_listbox(state);
    refresh_selected_status_ui(state);
}

fn refresh_forwards_listbox(state: &WindowState) {
    let Some(ctrl) = &state.controls else {
        return;
    };
    unsafe {
        let _ = SendMessageW(
            ctrl.list_forwards,
            LB_RESETCONTENT,
            Some(WPARAM(0)),
            Some(LPARAM(0)),
        );
    }
    for fwd in &state.editing_forwards {
        listbox_add(ctrl.list_forwards, &fwd.display());
    }
}

fn add_forward_from_inputs(state: &mut WindowState) {
    let Some(ctrl) = &state.controls else {
        return;
    };
    let local_port = match get_window_text(ctrl.edit_fwd_local).trim().parse::<u16>() {
        Ok(p) if p > 0 => p,
        _ => {
            set_editor_error(state, "El puerto local debe ser un número entre 1 y 65535.");
            return;
        }
    };
    let remote_raw = get_window_text(ctrl.edit_fwd_remote);
    let (remote_host, remote_port) = match parse_host_port(remote_raw.trim()) {
        Ok(pair) => pair,
        Err(err) => {
            set_editor_error(state, &err);
            return;
        }
    };
    if state
        .editing_forwards
        .iter()
        .any(|f| f.local_port == local_port)
    {
        set_editor_error(
            state,
            &format!("El puerto local {local_port} ya existe en este perfil."),
        );
        return;
    }
    state
        .editing_forwards
        .push(ForwardRule::new(local_port, remote_host, remote_port));
    refresh_forwards_listbox(state);
    set_editor_error(state, "Ninguno");
}

fn remove_selected_forward(state: &mut WindowState) {
    let Some(ctrl) = &state.controls else {
        return;
    };
    if let Some(idx) = listbox_get_sel(ctrl.list_forwards)
        && idx < state.editing_forwards.len()
    {
        state.editing_forwards.remove(idx);
        refresh_forwards_listbox(state);
    }
}

fn save_editor_profile(state: &mut WindowState) -> Result<TunnelProfile, String> {
    let ctrl = state
        .controls
        .as_ref()
        .ok_or_else(|| "Controles no inicializados.".to_string())?;

    let name = get_window_text(ctrl.edit_name).trim().to_string();
    let host = get_window_text(ctrl.edit_server).trim().to_string();
    let ssh_port = get_window_text(ctrl.edit_ssh_port)
        .trim()
        .parse::<u16>()
        .map_err(|_| "El puerto SSH debe ser un número entre 1 y 65535.".to_string())?;
    let user_raw = get_window_text(ctrl.edit_user);
    let user = if user_raw.trim().is_empty() {
        None
    } else {
        Some(user_raw.trim().to_string())
    };
    let reconnect_policy = match combo_get_sel(ctrl.combo_reconnect) {
        Some(1) => ReconnectPolicy::Auto,
        _ => ReconnectPolicy::Manual,
    };
    let identity_raw = get_window_text(ctrl.edit_identity);
    let identity_file = if identity_raw.trim().is_empty() {
        None
    } else {
        Some(PathBuf::from(identity_raw.trim()))
    };

    let mut profile = TunnelProfile {
        id: state.selected_profile_id,
        name,
        host,
        user,
        ssh_port,
        forwards: state.editing_forwards.clone(),
        identity_file,
        known_hosts_file: state.editing_known_hosts.clone(),
        strict_host_key_checking: state.editing_strict,
        reconnect_policy,
        connect_timeout_secs: state.editing_timeout,
    };
    profile.validate()?;

    let saved_id = state
        .storage
        .lock()
        .map_err(|_| "No se pudo bloquear la base de datos SQLite.".to_string())?
        .save_profile(&profile)?;
    profile.id = Some(saved_id);
    reload_profiles_from_db(state, Some(saved_id));
    Ok(profile)
}

fn connect_all_profiles(state: &mut WindowState) {
    let to_connect: Vec<TunnelProfile> = state
        .profiles
        .iter()
        .filter(|p| {
            let id = p.id.unwrap_or(0);
            let st = state
                .snapshots
                .get(&id)
                .map(|s| s.state)
                .unwrap_or(TunnelState::Disconnected);
            !matches!(
                st,
                TunnelState::Connecting | TunnelState::Connected | TunnelState::Reconnecting
            )
        })
        .cloned()
        .collect();

    if let Some(manager) = &mut state.manager {
        for profile in to_connect {
            manager.connect(profile);
        }
    }
}

fn refresh_selected_status_ui(state: &WindowState) {
    let Some(ctrl) = &state.controls else {
        return;
    };
    let snapshot = state
        .selected_profile_id
        .and_then(|id| state.snapshots.get(&id).cloned())
        .unwrap_or_default();

    let status_text = match (
        snapshot.state,
        snapshot.pid,
        snapshot.retry_attempt,
        snapshot.retry_max,
    ) {
        (TunnelState::Connected, Some(pid), _, _) => {
            format!("{} (ssh.exe PID {})", snapshot.state.label_es(), pid)
        }
        (TunnelState::Reconnecting, _, Some(attempt), Some(max)) => {
            format!("Reintentando ({attempt}/{max})...")
        }
        _ => snapshot.state.label_es().to_string(),
    };
    set_window_text(ctrl.static_status, &status_text);

    let err_text = snapshot
        .last_error
        .as_deref()
        .filter(|s| !s.is_empty())
        .or(state.initial_warning.as_deref())
        .unwrap_or("Ninguno");
    set_window_text(ctrl.edit_error, err_text);

    let is_busy = matches!(
        snapshot.state,
        TunnelState::Connecting | TunnelState::Connected | TunnelState::Reconnecting
    );
    for h in [
        ctrl.edit_name,
        ctrl.edit_server,
        ctrl.edit_ssh_port,
        ctrl.edit_user,
        ctrl.combo_reconnect,
        ctrl.edit_identity,
        ctrl.btn_browse_key,
        ctrl.edit_fwd_local,
        ctrl.edit_fwd_remote,
        ctrl.btn_add_fwd,
        ctrl.btn_remove_fwd,
        ctrl.btn_save,
        ctrl.btn_connect,
    ] {
        enable_window(h, !is_busy);
    }
    enable_window(ctrl.btn_disconnect, is_busy);

    let secondary = match snapshot.state {
        TunnelState::Connecting | TunnelState::Reconnecting => "Cancelar",
        _ => "Desconectar",
    };
    set_window_text(ctrl.btn_disconnect, secondary);
}

fn set_editor_error(state: &WindowState, msg: &str) {
    if let Some(ctrl) = &state.controls {
        set_window_text(ctrl.edit_error, msg);
    }
}

fn refresh_history_profile_combo(state: &mut WindowState) {
    let Some(ctrl) = &state.controls else {
        return;
    };
    unsafe {
        let _ = SendMessageW(
            ctrl.hist_profile,
            CB_RESETCONTENT,
            Some(WPARAM(0)),
            Some(LPARAM(0)),
        );
    }
    state.history_profile_ids.clear();
    combo_add(ctrl.hist_profile, "Todos los perfiles");
    state.history_profile_ids.push(None);
    for p in &state.profiles {
        combo_add(ctrl.hist_profile, &p.name);
        state.history_profile_ids.push(p.id);
    }
    combo_set_sel(ctrl.hist_profile, 0);
}

fn read_history_filter(state: &WindowState) -> HistoryFilter {
    let Some(ctrl) = &state.controls else {
        return HistoryFilter::default();
    };
    let profile_id = combo_get_sel(ctrl.hist_profile)
        .and_then(|idx| state.history_profile_ids.get(idx).copied())
        .flatten();
    let result = match combo_get_sel(ctrl.hist_result) {
        Some(1) => Some(AttemptResult::Completed),
        Some(2) => Some(AttemptResult::Failed),
        Some(3) => Some(AttemptResult::Cancelled),
        Some(4) => Some(AttemptResult::Interrupted),
        _ => None,
    };
    let query_raw = get_window_text(ctrl.hist_query);
    let query = if query_raw.trim().is_empty() {
        None
    } else {
        Some(query_raw.trim().to_string())
    };
    let min_duration_secs = get_window_text(ctrl.hist_min_dur)
        .trim()
        .parse::<i64>()
        .ok()
        .filter(|&v| v >= 0);

    HistoryFilter {
        profile_id,
        result,
        query,
        from_ts: None,
        to_ts: None,
        min_duration_secs,
    }
}

/// Runs the SQLite paginated history query off the Win32 UI thread.
fn request_history_page_async(state: &WindowState) {
    let filter = read_history_filter(state);
    let page = state.history_page;
    let storage_ref = Arc::clone(&state.storage);
    let slot_ref = Arc::clone(&state.pending_history);
    let hwnd_raw = state.hwnd.0 as usize;

    thread::spawn(move || {
        let res = storage_ref
            .lock()
            .map_err(|_| "No se pudo consultar la base de datos SQLite.".to_string())
            .and_then(|db| db.query_history_page(&filter, page, HISTORY_PAGE_SIZE));
        if let Ok(mut guard) = slot_ref.lock() {
            *guard = Some(res);
        }
        unsafe {
            let _ = PostMessageW(
                Some(HWND(hwnd_raw as *mut _)),
                WM_APP_HISTORY_LOADED,
                WPARAM(0),
                LPARAM(0),
            );
        }
    });
}

fn apply_history_result(state: &mut WindowState, result: Result<HistoryPage, String>) {
    let Some(ctrl) = &state.controls else {
        return;
    };
    match result {
        Ok(page) => {
            state.history_page = page.page;
            state.history_total_pages = page.total_pages();
            unsafe {
                let _ = SendMessageW(
                    ctrl.list_history,
                    LVM_DELETEALLITEMS,
                    Some(WPARAM(0)),
                    Some(LPARAM(0)),
                );
            }
            for (row_idx, item) in page.items.iter().enumerate() {
                let date_str = format_timestamp_utc(item.started_at);
                let dur_str = item.duration_display();
                let reason_str = item.reason.as_deref().unwrap_or("-");
                listview_insert_row(
                    ctrl.list_history,
                    row_idx as i32,
                    &[
                        &date_str,
                        &item.profile_name,
                        &item.server_snapshot,
                        item.result.label_es(),
                        &dur_str,
                        reason_str,
                    ],
                );
            }
            let summary = format!(
                "Página {} de {} ({} registros)",
                state.history_page + 1,
                state.history_total_pages,
                page.total_count
            );
            set_window_text(ctrl.static_hist_page, &summary);
            enable_window(ctrl.btn_hist_prev, state.history_page > 0);
            enable_window(
                ctrl.btn_hist_next,
                state.history_page + 1 < state.history_total_pages,
            );
        }
        Err(err) => {
            set_window_text(ctrl.static_hist_page, &format!("Error: {err}"));
        }
    }
}

fn browse_private_key_file(owner: HWND) -> Option<PathBuf> {
    let mut file_buf = vec![0u16; 1024];
    let filter: Vec<u16> =
        OsStr::new("Todos los archivos (*.*)\0*.*\0Llaves SSH (*.pem;*.key)\0*.pem;*.key\0\0")
            .encode_wide()
            .collect();
    let title = to_wide_null("Seleccionar llave privada SSH");

    let mut ofn = OPENFILENAMEW {
        lStructSize: std::mem::size_of::<OPENFILENAMEW>() as u32,
        hwndOwner: owner,
        lpstrFilter: PCWSTR(filter.as_ptr()),
        lpstrFile: PWSTR(file_buf.as_mut_ptr()),
        nMaxFile: file_buf.len() as u32,
        lpstrTitle: PCWSTR(title.as_ptr()),
        Flags: OFN_FILEMUSTEXIST | OFN_HIDEREADONLY | OFN_NOCHANGEDIR,
        ..Default::default()
    };

    let ok = unsafe { GetOpenFileNameW(&mut ofn) }.as_bool();
    if !ok {
        return None;
    }
    let len = file_buf.iter().position(|&c| c == 0).unwrap_or(0);
    if len == 0 {
        return None;
    }
    Some(PathBuf::from(String::from_utf16_lossy(&file_buf[..len])))
}

fn get_window_state<'a>(hwnd: HWND) -> Option<&'a mut WindowState> {
    let ptr = unsafe { GetWindowLongPtrW(hwnd, GWLP_USERDATA) } as *mut WindowState;
    unsafe { ptr.as_mut() }
}

fn create_ui_font() -> HFONT {
    let mut ncm = NONCLIENTMETRICSW {
        cbSize: std::mem::size_of::<NONCLIENTMETRICSW>() as u32,
        ..Default::default()
    };
    let ok = unsafe {
        SystemParametersInfoW(
            SPI_GETNONCLIENTMETRICS,
            ncm.cbSize,
            Some(std::ptr::addr_of_mut!(ncm).cast()),
            Default::default(),
        )
    };
    if ok.is_ok() {
        unsafe { CreateFontIndirectW(&ncm.lfMessageFont) }
    } else {
        HFONT::default()
    }
}

fn set_control_font(hwnd: HWND, font: HFONT) {
    if !font.0.is_null() {
        unsafe {
            let _ = SendMessageW(
                hwnd,
                WM_SETFONT,
                Some(WPARAM(font.0 as usize)),
                Some(LPARAM(1)),
            );
        }
    }
}

fn create_label(parent: HWND, font: HFONT, text: &str, x: i32, y: i32, w: i32, h: i32) -> HWND {
    create_static_with_id(parent, font, text, x, y, w, h, 0)
}

#[allow(clippy::too_many_arguments)]
fn create_static_with_id(
    parent: HWND,
    font: HFONT,
    text: &str,
    x: i32,
    y: i32,
    w: i32,
    h: i32,
    id: isize,
) -> HWND {
    let text_w = to_wide_null(text);
    let ctrl = unsafe {
        CreateWindowExW(
            Default::default(),
            w!("STATIC"),
            PCWSTR(text_w.as_ptr()),
            WS_CHILD | WS_VISIBLE,
            x,
            y,
            w,
            h,
            Some(parent),
            Some(HMENU(id as *mut _)),
            None,
            None,
        )
    }
    .unwrap_or_default();
    set_control_font(ctrl, font);
    ctrl
}

#[allow(clippy::too_many_arguments)]
fn create_edit(
    parent: HWND,
    font: HFONT,
    text: &str,
    x: i32,
    y: i32,
    w: i32,
    h: i32,
    id: isize,
) -> HWND {
    let text_w = to_wide_null(text);
    let ctrl = unsafe {
        CreateWindowExW(
            WS_EX_CLIENTEDGE,
            w!("EDIT"),
            PCWSTR(text_w.as_ptr()),
            WS_CHILD | WS_VISIBLE | WS_TABSTOP | WS_BORDER | WINDOW_STYLE(ES_AUTOHSCROLL as u32),
            x,
            y,
            w,
            h,
            Some(parent),
            Some(HMENU(id as *mut _)),
            None,
            None,
        )
    }
    .unwrap_or_default();
    set_control_font(ctrl, font);
    ctrl
}

#[allow(clippy::too_many_arguments)]
fn create_multiline_readonly_edit(
    parent: HWND,
    font: HFONT,
    text: &str,
    x: i32,
    y: i32,
    w: i32,
    h: i32,
    id: isize,
) -> HWND {
    let text_w = to_wide_null(text);
    let ctrl = unsafe {
        CreateWindowExW(
            WS_EX_CLIENTEDGE,
            w!("EDIT"),
            PCWSTR(text_w.as_ptr()),
            WS_CHILD | WS_VISIBLE | WS_VSCROLL | WINDOW_STYLE((ES_MULTILINE | ES_READONLY) as u32),
            x,
            y,
            w,
            h,
            Some(parent),
            Some(HMENU(id as *mut _)),
            None,
            None,
        )
    }
    .unwrap_or_default();
    set_control_font(ctrl, font);
    ctrl
}

#[allow(clippy::too_many_arguments)]
fn create_button(
    parent: HWND,
    font: HFONT,
    text: &str,
    x: i32,
    y: i32,
    w: i32,
    h: i32,
    id: isize,
) -> HWND {
    let text_w = to_wide_null(text);
    let ctrl = unsafe {
        CreateWindowExW(
            Default::default(),
            w!("BUTTON"),
            PCWSTR(text_w.as_ptr()),
            WS_CHILD | WS_VISIBLE | WS_TABSTOP | WINDOW_STYLE(BS_PUSHBUTTON as u32),
            x,
            y,
            w,
            h,
            Some(parent),
            Some(HMENU(id as *mut _)),
            None,
            None,
        )
    }
    .unwrap_or_default();
    set_control_font(ctrl, font);
    ctrl
}

#[allow(clippy::too_many_arguments)]
fn create_listbox(parent: HWND, font: HFONT, x: i32, y: i32, w: i32, h: i32, id: isize) -> HWND {
    let ctrl = unsafe {
        CreateWindowExW(
            WS_EX_CLIENTEDGE,
            w!("LISTBOX"),
            PCWSTR::null(),
            WS_CHILD | WS_VISIBLE | WS_TABSTOP | WS_VSCROLL | WINDOW_STYLE(LBS_NOTIFY as u32),
            x,
            y,
            w,
            h,
            Some(parent),
            Some(HMENU(id as *mut _)),
            None,
            None,
        )
    }
    .unwrap_or_default();
    set_control_font(ctrl, font);
    ctrl
}

#[allow(clippy::too_many_arguments)]
fn create_combobox(parent: HWND, font: HFONT, x: i32, y: i32, w: i32, h: i32, id: isize) -> HWND {
    let ctrl = unsafe {
        CreateWindowExW(
            Default::default(),
            w!("COMBOBOX"),
            PCWSTR::null(),
            WS_CHILD | WS_VISIBLE | WS_TABSTOP | WS_VSCROLL | WINDOW_STYLE(CBS_DROPDOWNLIST as u32),
            x,
            y,
            w,
            h,
            Some(parent),
            Some(HMENU(id as *mut _)),
            None,
            None,
        )
    }
    .unwrap_or_default();
    set_control_font(ctrl, font);
    ctrl
}

#[allow(clippy::too_many_arguments)]
fn create_listview(parent: HWND, font: HFONT, x: i32, y: i32, w: i32, h: i32, id: isize) -> HWND {
    let ctrl = unsafe {
        CreateWindowExW(
            WS_EX_CLIENTEDGE,
            w!("SysListView32"),
            PCWSTR::null(),
            WS_CHILD | WS_VISIBLE | WS_BORDER | WINDOW_STYLE(LVS_REPORT | LVS_SINGLESEL),
            x,
            y,
            w,
            h,
            Some(parent),
            Some(HMENU(id as *mut _)),
            None,
            None,
        )
    }
    .unwrap_or_default();
    set_control_font(ctrl, font);
    ctrl
}

fn setup_history_columns(lv: HWND) {
    let cols = [
        ("Fecha (UTC)", 132),
        ("Perfil", 122),
        ("Servidor", 138),
        ("Resultado", 118),
        ("Duración", 90),
        ("Motivo", 216),
    ];
    for (idx, (title, width)) in cols.iter().enumerate() {
        let mut text = to_wide_null(title);
        let col = LVCOLUMNW {
            mask: LVCF_FMT | LVCF_WIDTH | LVCF_TEXT,
            fmt: LVCFMT_LEFT,
            cx: *width,
            pszText: PWSTR(text.as_mut_ptr()),
            ..Default::default()
        };
        unsafe {
            let _ = SendMessageW(
                lv,
                LVM_INSERTCOLUMNW,
                Some(WPARAM(idx)),
                Some(LPARAM(std::ptr::addr_of!(col) as isize)),
            );
        }
    }
}

fn listview_insert_row(lv: HWND, row: i32, cols: &[&str]) {
    if cols.is_empty() {
        return;
    }
    let mut first = to_wide_null(cols[0]);
    let item = LVITEMW {
        mask: LVIF_TEXT,
        iItem: row,
        iSubItem: 0,
        pszText: PWSTR(first.as_mut_ptr()),
        ..Default::default()
    };
    unsafe {
        let _ = SendMessageW(
            lv,
            LVM_INSERTITEMW,
            Some(WPARAM(0)),
            Some(LPARAM(std::ptr::addr_of!(item) as isize)),
        );
    }
    for (sub_idx, value) in cols.iter().enumerate().skip(1) {
        let mut text = to_wide_null(value);
        let sub_item = LVITEMW {
            mask: LVIF_TEXT,
            iItem: row,
            iSubItem: sub_idx as i32,
            pszText: PWSTR(text.as_mut_ptr()),
            ..Default::default()
        };
        unsafe {
            let _ = SendMessageW(
                lv,
                LVM_SETITEMTEXTW,
                Some(WPARAM(row as usize)),
                Some(LPARAM(std::ptr::addr_of!(sub_item) as isize)),
            );
        }
    }
}

fn listbox_add(hwnd: HWND, text: &str) {
    let wide = to_wide_null(text);
    unsafe {
        let _ = SendMessageW(
            hwnd,
            LB_ADDSTRING,
            Some(WPARAM(0)),
            Some(LPARAM(wide.as_ptr() as isize)),
        );
    }
}

fn listbox_get_sel(hwnd: HWND) -> Option<usize> {
    let res = unsafe { SendMessageW(hwnd, LB_GETCURSEL, Some(WPARAM(0)), Some(LPARAM(0))) }.0;
    if res < 0 { None } else { Some(res as usize) }
}

fn combo_add(hwnd: HWND, text: &str) {
    let wide = to_wide_null(text);
    unsafe {
        let _ = SendMessageW(
            hwnd,
            CB_ADDSTRING,
            Some(WPARAM(0)),
            Some(LPARAM(wide.as_ptr() as isize)),
        );
    }
}

fn combo_set_sel(hwnd: HWND, idx: usize) {
    unsafe {
        let _ = SendMessageW(hwnd, CB_SETCURSEL, Some(WPARAM(idx)), Some(LPARAM(0)));
    }
}

fn combo_get_sel(hwnd: HWND) -> Option<usize> {
    let res = unsafe { SendMessageW(hwnd, CB_GETCURSEL, Some(WPARAM(0)), Some(LPARAM(0))) }.0;
    if res < 0 { None } else { Some(res as usize) }
}

fn enable_window(hwnd: HWND, enabled: bool) {
    unsafe {
        let _ = EnableWindow(hwnd, enabled);
    }
}

#[allow(clippy::too_many_arguments)]
fn create_checkbox(
    parent: HWND,
    font: HFONT,
    text: &str,
    x: i32,
    y: i32,
    w: i32,
    h: i32,
    id: isize,
) -> HWND {
    let text_w = to_wide_null(text);
    let ctrl = unsafe {
        CreateWindowExW(
            Default::default(),
            w!("BUTTON"),
            PCWSTR(text_w.as_ptr()),
            WS_CHILD | WS_VISIBLE | WS_TABSTOP | WINDOW_STYLE(BS_AUTOCHECKBOX as u32),
            x,
            y,
            w,
            h,
            Some(parent),
            Some(HMENU(id as *mut _)),
            None,
            None,
        )
    }
    .unwrap_or_default();
    set_control_font(ctrl, font);
    ctrl
}

fn set_checkbox(hwnd: HWND, checked: bool) {
    let state = if checked {
        BST_CHECKED_VAL
    } else {
        BST_UNCHECKED_VAL
    };
    unsafe {
        let _ = SendMessageW(hwnd, BM_SETCHECK, Some(WPARAM(state)), Some(LPARAM(0)));
    }
}

fn is_checkbox_checked(hwnd: HWND) -> bool {
    let res = unsafe { SendMessageW(hwnd, BM_GETCHECK, Some(WPARAM(0)), Some(LPARAM(0))) }.0;
    res as usize == BST_CHECKED_VAL
}

fn set_window_text(hwnd: HWND, text: &str) {
    let wide = to_wide_null(text);
    unsafe {
        let _ = SetWindowTextW(hwnd, PCWSTR(wide.as_ptr()));
    }
}

fn get_window_text(hwnd: HWND) -> String {
    let len = unsafe { GetWindowTextLengthW(hwnd) };
    if len <= 0 {
        return String::new();
    }
    let mut buf = vec![0u16; (len + 1) as usize];
    let copied = unsafe { GetWindowTextW(hwnd, &mut buf) } as usize;
    String::from_utf16_lossy(&buf[..copied])
}

fn to_wide_null(text: &str) -> Vec<u16> {
    OsStr::new(text)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

fn parse_host_port(spec: &str) -> Result<(String, u16), String> {
    let (host, port_str) = spec.rsplit_once(':').ok_or_else(|| {
        "El destino remoto debe tener el formato host:puerto (por ejemplo, 127.0.0.1:3000)."
            .to_string()
    })?;
    let host = host.trim();
    if host.is_empty() {
        return Err("Debes indicar el host de destino remoto.".to_string());
    }
    let port = port_str
        .trim()
        .parse::<u16>()
        .map_err(|_| "El puerto remoto debe ser un número entre 1 y 65535.".to_string())?;
    if port == 0 {
        return Err("El puerto remoto debe estar entre 1 y 65535.".to_string());
    }
    Ok((host.to_string(), port))
}
