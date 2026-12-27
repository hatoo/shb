//! ctrlc invokes the callback on a dedicated thread, so it can safely wake
//! every blocked worker through its cross-platform poller.
use polling::Poller;
use std::sync::{
    Arc, Mutex, Weak,
    atomic::{AtomicBool, Ordering},
};

static REQUESTED: AtomicBool = AtomicBool::new(false);
static WORKERS: Mutex<Vec<Weak<Poller>>> = Mutex::new(Vec::new());

pub fn requested() -> bool {
    REQUESTED.load(Ordering::SeqCst)
}

pub fn install() {
    ctrlc::set_handler(|| {
        if REQUESTED.swap(true, Ordering::SeqCst) {
            std::process::exit(130);
        }
        for poller in WORKERS.lock().unwrap().iter().filter_map(Weak::upgrade) {
            let _ = poller.notify();
        }
    })
    .expect("install Ctrl-C handler");
}

pub fn subscribe(poller: &Arc<Poller>) -> std::io::Result<()> {
    WORKERS.lock().unwrap().push(Arc::downgrade(poller));
    if requested() {
        poller.notify()?;
    }
    Ok(())
}
