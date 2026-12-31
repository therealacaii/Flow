use super::*;
use periods::Range;

pub(super) struct Request {
    pub source: HistorySource,
    pub range: Range,
    pub title: &'static str,
    pub body: Value,
}

// Archive reads must never replace a newer live VPN snapshot. Allow one
// worker and one replaceable request, including during rapid preset changes.
#[derive(Default)]
pub(super) struct Queue {
    generation: Cell<u64>,
    running: Cell<bool>,
    queued: RefCell<Option<Request>>,
}

impl Queue {
    pub fn invalidate(&self) {
        self.generation.set(self.generation.get().wrapping_add(1));
        self.queued.take();
    }

    pub fn submit(
        self: &Rc<Self>,
        ui: &Rc<Ui>,
        request: Request,
        feedback: &Label,
        render: impl Fn(&Value, &Request) + 'static,
    ) {
        if ui.smoke {
            return;
        }
        self.invalidate();
        self.queued.replace(Some(request));
        show(feedback, t("Загрузка…", "Loading…"));
        if self.running.replace(true) {
            return;
        }
        let queue = self.clone();
        let weak = Rc::downgrade(ui);
        let feedback = feedback.clone();
        glib::MainContext::default().spawn_local(async move {
            while let Some(mut req) = queue.queued.take() {
                let generation = queue.generation.get();
                let body = req.body.take();
                let result = gio::spawn_blocking(move || flow_protocol::call(body))
                    .await
                    .unwrap_or_else(|_| Err("worker_failed".into()));
                if !weak.upgrade().is_some_and(|ui| ui.window.is_visible()) {
                    break;
                }
                if generation != queue.generation.get() {
                    continue;
                }
                match result {
                    Ok(s) if !req.source.matches(&s) => {
                        show(&feedback, messages::error("history_layer_mismatch"));
                    }
                    Ok(s) if req.range.accepts(&s) => {
                        show(
                            &feedback,
                            if s["archive_gap"] == true {
                                messages::error("archive_gap")
                            } else {
                                ""
                            },
                        );
                        render(&s, &req);
                    }
                    Ok(_) => show(
                        &feedback,
                        t(
                            "Служба вернула другой период. Повторите запрос.",
                            "The service returned a different range. Try again.",
                        ),
                    ),
                    Err(code) => show(&feedback, messages::error(&code)),
                }
            }
            queue.running.set(false);
        });
    }
}
