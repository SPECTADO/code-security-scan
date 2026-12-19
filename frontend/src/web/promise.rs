//! Awaiting a JavaScript `Promise` from an NSH task, with the queue-plus-spawn rule: the
//! `then`/`catch` callbacks only hand the settled value to a oneshot channel; the awaiting task
//! continues on the engine thread.

use js_sys::Promise;
use wasm_bindgen::JsValue;
use wasm_bindgen::closure::Closure;

use crate::util::oneshot;

/// Resolves with the promise's value, or `Err(reason)` when it rejects.
pub async fn settle(promise: Promise) -> Result<JsValue, JsValue> {
    let (tx, rx) = oneshot::<Result<JsValue, JsValue>>();
    let tx = std::rc::Rc::new(std::cell::RefCell::new(Some(tx)));
    let tx_ok = tx.clone();
    let on_ok = Closure::once(move |v: JsValue| {
        if let Some(tx) = tx_ok.borrow_mut().take() {
            tx.send(Ok(v));
        }
    });
    let on_err = Closure::once(move |e: JsValue| {
        if let Some(tx) = tx.borrow_mut().take() {
            tx.send(Err(e));
        }
    });
    let _ = promise.then2(&on_ok, &on_err);
    // The closures must outlive this call; they are freed by the JS GC after settling.
    on_ok.forget();
    on_err.forget();
    rx.await
        .unwrap_or_else(|| Err(JsValue::from_str("promise dropped")))
}
