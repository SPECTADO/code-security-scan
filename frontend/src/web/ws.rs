//! WebSocket to `/api/v1/ws` (contract § WebSocket) through `web-sys`.
//!
//! NSH 0.10.1 still has no Rust WebSocket API for app code (only TSX's `WebSocket` class and
//! `websocket` module), so this uses the browser's WebSocket. The session cookie and `Origin` go
//! with the same-origin handshake. JS callbacks only queue events and wake [`pump`], a task the
//! root component spawns, which applies them to signals on the engine thread.

use std::cell::RefCell;
use std::collections::VecDeque;
use std::future::poll_fn;
use std::task::{Poll, Waker};

use api_types::ErrorCode;
use api_types::ws::{ClientMessage, ServerMessage};
use wasm_bindgen::JsCast;
use wasm_bindgen::closure::Closure;
use web_sys::{CloseEvent, MessageEvent, WebSocket};

use crate::app::{AppCtx, WsStatus, log_line};

enum WsEvent {
    Open,
    Message(String),
    Close(u16),
}

#[derive(Default)]
struct Inbox {
    events: VecDeque<WsEvent>,
    waker: Option<Waker>,
}

thread_local! {
    /// The one open socket (the page's thread is the engine's).
    static SOCKET: RefCell<Option<WebSocket>> = const { RefCell::new(None) };
    static INBOX: RefCell<Inbox> = RefCell::default();
    /// Increases with every new socket so events of a closed one are ignored.
    static GENERATION: RefCell<u64> = const { RefCell::new(0) };
}

fn push(event: WsEvent) {
    let waker = INBOX.with(|i| {
        let mut i = i.borrow_mut();
        i.events.push_back(event);
        i.waker.take()
    });
    if let Some(w) = waker {
        w.wake();
    }
}

/// Applies socket events to the app's signals; runs for the app's lifetime.
pub async fn pump(ctx: AppCtx) {
    loop {
        let event = poll_fn(|cx| {
            INBOX.with(|i| {
                let mut i = i.borrow_mut();
                match i.events.pop_front() {
                    Some(e) => Poll::Ready(e),
                    None => {
                        i.waker = Some(cx.waker().clone());
                        Poll::Pending
                    }
                }
            })
        })
        .await;
        match event {
            WsEvent::Open => {
                ctx.ws_status.set(WsStatus::Open);
                send(&ClientMessage::Ping {
                    nonce: Some("hello".into()),
                });
            }
            WsEvent::Message(text) => match serde_json::from_str::<ServerMessage>(&text) {
                Ok(ServerMessage::Event(event)) => ctx.ws_last_event.set(Some(event)),
                Ok(ServerMessage::Error {
                    code: ErrorCode::Unauthenticated,
                    ..
                }) => {
                    ctx.session_lost();
                }
                Ok(ServerMessage::Error { code, message }) => {
                    log_line(&format!("ws error {}: {message}", code.as_str()));
                }
                Ok(ServerMessage::Hello { .. } | ServerMessage::Pong { .. }) => {}
                Err(e) => log_line(&format!("ws: unreadable message ({e}): {text}")),
            },
            WsEvent::Close(code) => ctx.ws_status.set(WsStatus::Closed(code)),
        }
    }
}

/// Sends a client message if the socket is open.
pub fn send(message: &ClientMessage) {
    let Ok(text) = serde_json::to_string(message) else {
        return;
    };
    SOCKET.with(|s| {
        if let Some(socket) = s.borrow().as_ref()
            && socket.ready_state() == WebSocket::OPEN
        {
            let _ = socket.send_with_str(&text);
        }
    });
}

/// Opens the socket unless one is open or connecting.
pub fn connect(ctx: AppCtx) {
    if SOCKET.with(|s| s.borrow().is_some()) {
        return;
    }
    let origin = ctx.origin.get_untracked();
    let url = format!(
        "{}{}/ws",
        origin.replacen("http", "ws", 1),
        api_types::API_PREFIX
    );
    let socket = match WebSocket::new(&url) {
        Ok(s) => s,
        Err(e) => {
            log_line(&format!("ws: cannot open {url}: {e:?}"));
            ctx.ws_status.set(WsStatus::Closed(1006));
            return;
        }
    };
    ctx.ws_status.set(WsStatus::Connecting);
    let generation = GENERATION.with(|g| {
        let mut g = g.borrow_mut();
        *g += 1;
        *g
    });
    let current = move || GENERATION.with(|g| *g.borrow() == generation);

    let on_open = Closure::<dyn FnMut()>::new(move || {
        if current() {
            push(WsEvent::Open);
        }
    });
    socket.set_onopen(Some(on_open.as_ref().unchecked_ref()));
    on_open.forget();

    let on_message = Closure::<dyn FnMut(MessageEvent)>::new(move |e: MessageEvent| {
        if current()
            && let Some(text) = e.data().as_string()
        {
            push(WsEvent::Message(text));
        }
    });
    socket.set_onmessage(Some(on_message.as_ref().unchecked_ref()));
    on_message.forget();

    let on_close = Closure::<dyn FnMut(CloseEvent)>::new(move |e: CloseEvent| {
        if current() {
            SOCKET.with(|s| s.borrow_mut().take());
            push(WsEvent::Close(e.code()));
        }
    });
    socket.set_onclose(Some(on_close.as_ref().unchecked_ref()));
    on_close.forget();

    SOCKET.with(|s| *s.borrow_mut() = Some(socket));
}

/// Closes the socket (logout, lost session).
pub fn disconnect() {
    GENERATION.with(|g| *g.borrow_mut() += 1);
    if let Some(socket) = SOCKET.with(|s| s.borrow_mut().take()) {
        let _ = socket.close();
        push(WsEvent::Close(1000));
    }
}
