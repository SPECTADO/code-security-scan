//! Small single-threaded helpers shared by the app (no extra crates).

use std::cell::RefCell;
use std::future::Future;
use std::pin::Pin;
use std::rc::Rc;
use std::task::{Context, Poll, Waker};

struct Inner<T> {
    value: Option<T>,
    waker: Option<Waker>,
    closed: bool,
}

/// Sending half of a [`oneshot`] channel.
pub struct Sender<T>(Rc<RefCell<Inner<T>>>);

/// Receiving half of a [`oneshot`] channel: a future resolving to `Some(value)`, or `None` when
/// the sender was dropped without sending.
pub struct Receiver<T>(Rc<RefCell<Inner<T>>>);

/// A single-value channel for the engine thread. Waking is safe from JavaScript callbacks: it
/// only stores the value and wakes the awaiting NSH task, which then touches signals itself
/// (the queue-plus-spawn rule of ADR 0013).
pub fn oneshot<T>() -> (Sender<T>, Receiver<T>) {
    let inner = Rc::new(RefCell::new(Inner {
        value: None,
        waker: None,
        closed: false,
    }));
    (Sender(inner.clone()), Receiver(inner))
}

impl<T> Sender<T> {
    pub fn send(self, value: T) {
        let waker = {
            let mut inner = self.0.borrow_mut();
            inner.value = Some(value);
            inner.waker.take()
        };
        if let Some(w) = waker {
            w.wake();
        }
    }
}

impl<T> Drop for Sender<T> {
    fn drop(&mut self) {
        let waker = {
            let mut inner = self.0.borrow_mut();
            inner.closed = true;
            inner.waker.take()
        };
        if let Some(w) = waker {
            w.wake();
        }
    }
}

impl<T> Future for Receiver<T> {
    type Output = Option<T>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<T>> {
        let mut inner = self.0.borrow_mut();
        if let Some(v) = inner.value.take() {
            Poll::Ready(Some(v))
        } else if inner.closed {
            Poll::Ready(None)
        } else {
            inner.waker = Some(cx.waker().clone());
            Poll::Pending
        }
    }
}

/// Formats an RFC 3339 timestamp for display (`2026-12-18 10:00 UTC`).
pub fn format_time(t: &api_types::Timestamp) -> String {
    let t = t.to_offset(time::UtcOffset::UTC);
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02} UTC",
        t.year(),
        u8::from(t.month()),
        t.day(),
        t.hour(),
        t.minute()
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn poll_once<F: Future + Unpin>(f: &mut F) -> Poll<F::Output> {
        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);
        Pin::new(f).poll(&mut cx)
    }

    #[test]
    fn oneshot_delivers_and_closes() {
        let (tx, mut rx) = oneshot::<u8>();
        assert!(poll_once(&mut rx).is_pending());
        tx.send(7);
        assert_eq!(poll_once(&mut rx), Poll::Ready(Some(7)));
        let (tx, mut rx) = oneshot::<u8>();
        drop(tx);
        assert_eq!(poll_once(&mut rx), Poll::Ready(None));
    }

    #[test]
    fn formats_time() {
        let t = time::macros::datetime!(2026-12-18 10:05:00 UTC);
        assert_eq!(format_time(&t), "2026-12-18 10:05 UTC");
    }
}
