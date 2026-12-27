//! Screen output and button input.
//!
//! The main thread puts what to show into a `Page`, and the GUI thread only draws it.

use alloc::borrow::Cow;
use alloc::boxed::Box;
use alloc::ffi::CString;
use alloc::vec::Vec;
use core::ffi::{CStr, c_void};
use core::ptr;
use core::sync::atomic::{AtomicPtr, AtomicU32, Ordering};

use flipperzero_sys as sys;
use opensk::ctap::secret::Secret;

use crate::art::{self, Art};
use crate::event;

pub type Text = Cow<'static, CStr>;

/// The most characters used for one line. Only about 40 fit on the screen.
const MAX_TEXT: usize = 64;
/// How long after an approval screen appears before OK is accepted. Avoids accidental presses while using a list.
const GUARD_MS: u32 = 500;

/// Turns characters that cannot be shown into `?`. Silently dropping them could make a name look like another site.
fn printable<'a>(bytes: impl Iterator<Item = &'a u8>) -> Text {
    let shown = |byte: &u8| match byte {
        b' '..=b'~' => *byte,
        _ => b'?',
    };
    CString::new(bytes.map(shown).collect::<Vec<u8>>())
        .unwrap_or_default()
        .into()
}

/// Fake sites imitate the start of the real name, so a long name keeps its end.
pub fn site_text(site: &str) -> Text {
    printable(site.as_bytes()[site.len().saturating_sub(MAX_TEXT)..].iter())
}

pub fn name_text(name: &str) -> Text {
    if name.is_empty() {
        c"(no name)".into()
    } else if name.bytes().any(|byte| !matches!(byte, b' '..=b'~')) {
        c"(can't show name)".into()
    } else {
        printable(name.as_bytes().iter().take(MAX_TEXT))
    }
}

/// Builds a string with up to two numbers filled in. core::fmt would add several KB.
pub fn number_text(form: &CStr, a: u32, b: u32) -> Text {
    let mut line = [0u8; 32];
    unsafe { sys::__wrap_snprintf(line.as_mut_ptr().cast(), line.len(), form.as_ptr(), a, b) };
    CString::from(CStr::from_bytes_until_nul(&line).unwrap_or_default()).into()
}

enum Item {
    Art(&'static Art, u8, u8),
    Title(u8, u8, Text),
    Line(u8, u8, Text),
    /// The horizontal center and the bottom edge.
    Center(u8, u8, Text),
    /// If it does not fit, uses the small font, and if still too long, cuts the start. `None` centers it.
    Site(Option<u8>, u8, u8, Text),
    /// If too long, cuts the end.
    Name(u8, u8, u8, Text),
    Left(Text),
    Ok(Text),
    Right(Text),
    /// The background of the selected row. Black and white are swapped until the next `Selected`.
    Bar(u8, u8),
    Selected,
    Scroll(u8, u8),
}

/// The contents of one screen. Coordinates match the official widgets: bottom edge for text, top left for pictures.
#[derive(Default)]
pub struct Page {
    items: Vec<Item>,
    /// Marks actions that cannot be undone by swapping black and white.
    danger: bool,
}

impl Page {
    fn with(mut self, item: Item) -> Self {
        self.items.push(item);
        self
    }
    pub fn art(self, art: &'static Art, x: u8, y: u8) -> Self {
        self.with(Item::Art(art, x, y))
    }
    pub fn title(self, x: u8, y: u8, text: impl Into<Text>) -> Self {
        self.with(Item::Title(x, y, text.into()))
    }
    pub fn line(self, x: u8, y: u8, text: impl Into<Text>) -> Self {
        self.with(Item::Line(x, y, text.into()))
    }
    pub fn center(self, y: u8, text: impl Into<Text>) -> Self {
        self.value(64, y, text)
    }
    pub fn value(self, x: u8, y: u8, text: impl Into<Text>) -> Self {
        self.with(Item::Center(x, y, text.into()))
    }
    pub fn site(self, x: Option<u8>, y: u8, room: u8, text: Text) -> Self {
        self.with(Item::Site(x, y, room, text))
    }
    pub fn name(self, x: u8, y: u8, room: u8, text: Text) -> Self {
        self.with(Item::Name(x, y, room, text))
    }
    pub fn left(self, text: impl Into<Text>) -> Self {
        self.with(Item::Left(text.into()))
    }
    pub fn ok(self, text: impl Into<Text>) -> Self {
        self.with(Item::Ok(text.into()))
    }
    pub fn right(self, text: impl Into<Text>) -> Self {
        self.with(Item::Right(text.into()))
    }
    pub fn bar(self, y: u8, height: u8) -> Self {
        self.with(Item::Bar(y, height))
    }
    pub fn selected(self) -> Self {
        self.with(Item::Selected)
    }
    pub fn scroll(self, position: usize, total: usize) -> Self {
        self.with(Item::Scroll(position as u8, total as u8))
    }

    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    /// Asks whether to delete. Confirmed with a long press of OK.
    pub fn danger(title: &'static CStr) -> Self {
        Self {
            danger: true,
            ..Self::default()
        }
        .title(40, 14, title)
        .art(&art::TRASH, 2, 1)
        .left(c"Cancel")
        .ok(c"Hold")
    }
}

/// The current screen. The GUI thread takes it out while drawing.
static PAGE: AtomicPtr<Page> = AtomicPtr::new(ptr::null_mut());
static VIEW_PORT: AtomicPtr<sys::ViewPort> = AtomicPtr::new(ptr::null_mut());
static GUI: AtomicPtr<sys::Gui> = AtomicPtr::new(ptr::null_mut());
static GUARD_START: AtomicU32 = AtomicU32::new(0);

fn replace_page(page: *mut Page) {
    let old = PAGE.swap(page, Ordering::AcqRel);
    if !old.is_null() {
        drop(unsafe { Box::from_raw(old) });
    }
}

/// Replaces the start (if `tail`) or the end with `...` until the text fits the width.
unsafe fn fit(canvas: *mut sys::Canvas, text: &CStr, room: u8, tail: bool) -> [u8; MAX_TEXT + 4] {
    let text = text.to_bytes();
    let mut line = [0; MAX_TEXT + 4];
    let mut kept = text.len().min(MAX_TEXT);
    line[..kept].copy_from_slice(&text[..kept]);
    while kept > 0
        && unsafe { sys::canvas_string_width(canvas, line.as_ptr().cast()) } > room.into()
    {
        kept -= 1;
        line.fill(0);
        if tail {
            line[..3].fill(b'.');
            line[3..3 + kept].copy_from_slice(&text[text.len() - kept..]);
        } else {
            line[..kept].copy_from_slice(&text[..kept]);
            line[kept..kept + 3].fill(b'.');
        }
    }
    line
}

unsafe extern "C" fn draw(canvas: *mut sys::Canvas, _context: *mut c_void) {
    let page = PAGE.swap(ptr::null_mut(), Ordering::AcqRel);
    if page.is_null() {
        return;
    }
    unsafe {
        paint(canvas, &*page);
        // If the next screen arrived while drawing, keep that one
        if PAGE
            .compare_exchange(ptr::null_mut(), page, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            drop(Box::from_raw(page));
        }
    }
}

unsafe fn paint(canvas: *mut sys::Canvas, page: &Page) {
    unsafe {
        sys::canvas_clear(canvas);
        sys::canvas_set_color(canvas, sys::ColorBlack);
        if page.danger {
            sys::canvas_draw_box(canvas, 0, 0, 128, 64);
            sys::canvas_invert_color(canvas);
        }
        for item in &page.items {
            let primary = matches!(item, Item::Title(..) | Item::Site(..));
            sys::canvas_set_font(
                canvas,
                if primary {
                    sys::FontPrimary
                } else {
                    sys::FontSecondary
                },
            );
            match item {
                Item::Art(art, x, y) => sys::canvas_draw_xbm(
                    canvas,
                    (*x).into(),
                    (*y).into(),
                    art.width.into(),
                    art.height.into(),
                    art.bits.as_ptr(),
                ),
                Item::Title(x, y, text) | Item::Line(x, y, text) => {
                    sys::canvas_draw_str(canvas, (*x).into(), (*y).into(), text.as_ptr());
                }
                Item::Center(x, y, text) => center(canvas, *x, *y, text.as_ptr().cast()),
                Item::Site(x, y, room, text) => {
                    if sys::canvas_string_width(canvas, text.as_ptr()) > (*room).into() {
                        sys::canvas_set_font(canvas, sys::FontSecondary);
                    }
                    let line = fit(canvas, text, *room, true);
                    match x {
                        Some(x) => sys::canvas_draw_str(
                            canvas,
                            (*x).into(),
                            (*y).into(),
                            line.as_ptr().cast(),
                        ),
                        None => center(canvas, 64, *y, line.as_ptr()),
                    }
                }
                Item::Name(x, y, room, text) => {
                    let line = fit(canvas, text, *room, false);
                    sys::canvas_draw_str(canvas, (*x).into(), (*y).into(), line.as_ptr().cast());
                }
                Item::Left(text) => sys::elements_button_left(canvas, text.as_ptr()),
                Item::Ok(text) => sys::elements_button_center(canvas, text.as_ptr()),
                Item::Right(text) => sys::elements_button_right(canvas, text.as_ptr()),
                Item::Bar(y, height) => {
                    sys::elements_slightly_rounded_box(
                        canvas,
                        0,
                        (*y).into(),
                        123,
                        (*height).into(),
                    );
                    sys::canvas_invert_color(canvas);
                }
                Item::Selected => sys::canvas_invert_color(canvas),
                Item::Scroll(position, total) => {
                    sys::elements_scrollbar(canvas, (*position).into(), (*total).into());
                }
            }
        }
    }
}

unsafe fn center(canvas: *mut sys::Canvas, x: u8, y: u8, text: *const u8) {
    unsafe {
        sys::canvas_draw_str_aligned(
            canvas,
            x.into(),
            y.into(),
            sys::AlignCenter,
            sys::AlignBottom,
            text.cast(),
        );
    }
}

unsafe extern "C" fn input(event: *mut sys::InputEvent, _context: *mut c_void) {
    let event = unsafe { &*event };
    if event.key == sys::InputKeyBack {
        if event.type_ == sys::InputTypeShort {
            event::notify(event::BACK);
        }
        return;
    }
    // Input sent remotely, for example over Bluetooth, does not prove that the user is present
    if unsafe { event.__bindgen_anon_1.sequence } & 3 != 0 {
        return;
    }
    let flag = match (event.key, event.type_) {
        // Judging by Short, on release, would let an OK pressed before the screen appeared count as approval
        (sys::InputKeyOk, sys::InputTypePress) => {
            let shown = GUARD_START.load(Ordering::Acquire);
            if unsafe { sys::furi_get_tick() }.wrapping_sub(shown) < GUARD_MS {
                return;
            }
            event::OK | event::ARMED
        }
        (sys::InputKeyOk, sys::InputTypeLong) if event::is_armed() => event::HOLD,
        (sys::InputKeyLeft, sys::InputTypeShort) => event::LEFT,
        (sys::InputKeyRight, sys::InputTypeShort) => event::RIGHT,
        (sys::InputKeyUp, sys::InputTypeShort | sys::InputTypeRepeat) => event::UP,
        (sys::InputKeyDown, sys::InputTypeShort | sys::InputTypeRepeat) => event::DOWN,
        _ => return,
    };
    event::notify(flag);
}

pub struct Ui {
    view_port: *mut sys::ViewPort,
    gui: *mut sys::Gui,
}

impl Ui {
    pub fn open() -> Self {
        event::bind_current_thread();
        let starting = Page::default()
            .title(44, 36, c"Starting...")
            .art(&art::GLASS, 4, 16);
        replace_page(Box::into_raw(Box::new(starting)));
        unsafe {
            let view_port = sys::view_port_alloc();
            sys::view_port_draw_callback_set(view_port, Some(draw), ptr::null_mut());
            sys::view_port_input_callback_set(view_port, Some(input), ptr::null_mut());
            let gui = sys::furi_record_open(c"gui".as_ptr()).cast();
            sys::gui_add_view_port(gui, view_port, sys::GuiLayerFullscreen);
            GUI.store(gui, Ordering::Release);
            VIEW_PORT.store(view_port, Ordering::Release);
            Self { view_port, gui }
        }
    }
}

impl Drop for Ui {
    fn drop(&mut self) {
        unsafe {
            sys::view_port_enabled_set(self.view_port, false);
            sys::gui_remove_view_port(self.gui, self.view_port);
            sys::furi_record_close(c"gui".as_ptr());
            sys::view_port_free(self.view_port);
        }
        replace_page(ptr::null_mut());
    }
}

/// A short vibration: the app is waiting for OK, or it approved an NFC request.
/// Silent if vibration is off in the Flipper's settings.
pub fn alert() {
    unsafe {
        let app = sys::furi_record_open(c"notification".as_ptr()).cast();
        sys::notification_message(app, &raw const sys::sequence_single_vibro);
        sys::furi_record_close(c"notification".as_ptr());
    }
}

/// Changes the screen, on top of the keyboard if that is open. Can only be called while `Ui` is open.
pub fn show(page: Page) {
    replace_page(Box::into_raw(Box::new(page)));
    let view_port = VIEW_PORT.load(Ordering::Acquire);
    unsafe {
        sys::gui_view_port_send_to_front(GUI.load(Ordering::Acquire), view_port);
        sys::view_port_update(view_port);
    }
}

/// Shows a screen that waits for an answer to a request. Buttons pressed before it do not count.
pub fn ask(page: Page) {
    show(page);
    GUARD_START.store(unsafe { sys::furi_get_tick() }, Ordering::Release);
    event::discard(event::KEYS | event::ARMED);
}

/// The firmware's keyboard. It can type only letters, digits, _ and space, and cannot hide the typed text.
pub struct Keyboard {
    holder: *mut sys::ViewHolder,
    input: *mut sys::TextInput,
    /// The text being entered, ending with 0.
    text: Secret<[u8]>,
    /// TextInput keeps only the address.
    _header: Text,
}

unsafe extern "C" fn on_save(_context: *mut c_void) {
    event::notify(event::TYPED);
}

unsafe extern "C" fn on_back(_context: *mut c_void) {
    event::notify(event::BACK);
}

impl Keyboard {
    pub fn open(header: Text, initial: &str, max_len: usize) -> Self {
        let mut text = Secret::new(max_len + 1);
        // A name that cannot be shown is typed again from empty
        if initial.bytes().all(|byte| matches!(byte, b' '..=b'~')) {
            let len = initial.len().min(max_len);
            text[..len].copy_from_slice(&initial.as_bytes()[..len]);
        }
        unsafe {
            let input = sys::text_input_alloc();
            sys::text_input_set_header_text(input, header.as_ptr());
            sys::text_input_set_result_callback(
                input,
                Some(on_save),
                ptr::null_mut(),
                text.as_mut_ptr().cast(),
                text.len(),
                false,
            );
            let holder = sys::view_holder_alloc();
            sys::view_holder_set_back_callback(holder, Some(on_back), ptr::null_mut());
            sys::view_holder_attach_to_gui(holder, GUI.load(Ordering::Acquire));
            sys::view_holder_set_view(holder, sys::text_input_get_view(input));
            Self {
                holder,
                input,
                text,
                _header: header,
            }
        }
    }

    /// Removes the screen on top and returns to typing.
    pub fn show(&self) {
        unsafe { sys::view_holder_send_to_front(self.holder) };
    }

    /// Closes the keyboard and returns the typed text.
    pub fn finish(mut self) -> Secret<[u8]> {
        self.hide();
        core::mem::replace(&mut self.text, Secret::new(0))
    }

    /// Waits until the held button is released, so it cannot be called from the GUI thread.
    fn hide(&mut self) {
        unsafe { sys::view_holder_set_view(self.holder, ptr::null_mut()) };
    }
}

impl Drop for Keyboard {
    fn drop(&mut self) {
        self.hide();
        unsafe {
            sys::view_holder_free(self.holder);
            sys::text_input_free(self.input);
        }
    }
}
