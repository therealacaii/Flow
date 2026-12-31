use crate::intercept_conf::InterceptConf;
use anyhow::{Result, ensure};
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::JoinSet;

pub struct Submission {
    pub selection: InterceptConf,
    pub written: oneshot::Sender<()>,
}

#[derive(Debug)]
pub struct Selection {
    sender: mpsc::Sender<Submission>,
    last: Option<oneshot::Receiver<()>>,
}

pub fn channel() -> (Selection, mpsc::Receiver<Submission>) {
    let (sender, receiver) = mpsc::channel(32);
    (Selection { sender, last: None }, receiver)
}

impl Selection {
    pub fn submit(&mut self, selection: InterceptConf) -> Result<()> {
        let (written, receipt) = oneshot::channel();
        self.sender
            .try_send(Submission { selection, written })
            .map_err(|_| anyhow::anyhow!("redirector queue unavailable"))?;
        self.last = Some(receipt);
        Ok(())
    }

    pub fn receipt(&mut self) -> Option<oneshot::Receiver<()>> {
        self.last.take()
    }
}

// Keep a separate outcome for shutdown. A worker error or panic must wake
// Python as a failure even if the other worker has already stopped.
#[derive(Clone, Debug)]
pub struct Completion(watch::Receiver<Option<bool>>);

impl Completion {
    pub fn start(mut tasks: JoinSet<Result<()>>) -> Self {
        let (sender, receiver) = watch::channel(None);
        tokio::spawn(async move {
            while let Some(result) = tasks.join_next().await {
                if !matches!(result, Ok(Ok(()))) {
                    tasks.shutdown().await;
                    sender.send_replace(Some(false));
                    return;
                }
            }
            sender.send_replace(Some(true));
        });
        Self(receiver)
    }

    pub async fn wait(mut self) -> Result<()> {
        let success = *self.0.wait_for(Option::is_some).await?;
        ensure!(success == Some(true), "redirector channel failed");
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::time::{Duration, timeout};

    #[test]
    fn full_queue_rejects_submission_without_dropping_accepted_updates() {
        let (mut selection, mut receiver) = channel();
        for _ in 0..32 {
            selection.submit(InterceptConf::disabled()).unwrap();
        }
        assert!(selection.submit(InterceptConf::disabled()).is_err());
        assert_eq!(receiver.len(), 32);
        receiver.try_recv().unwrap();
        selection.submit(InterceptConf::disabled()).unwrap();
    }

    #[tokio::test]
    async fn queued_selection_is_not_a_completed_write() {
        let (mut selection, mut receiver) = channel();
        selection.submit(InterceptConf::disabled()).unwrap();
        let mut pending = selection.receipt().unwrap();
        let request = receiver.recv().await.unwrap();
        assert!(
            timeout(Duration::from_millis(20), &mut pending)
                .await
                .is_err()
        );
        drop(request);
        assert!(pending.await.is_err());
        selection.submit(InterceptConf::disabled()).unwrap();
        receiver.recv().await.unwrap().written.send(()).unwrap();
        selection.receipt().unwrap().await.unwrap();
    }

    #[tokio::test]
    async fn shutdown_propagates_control_channel_failure() {
        for fail in [true, false] {
            let mut work = JoinSet::new();
            work.spawn(async move {
                ensure!(!fail, "synthetic failure");
                Ok(())
            });
            let completion = Completion::start(work);
            assert_eq!(completion.clone().wait().await.is_err(), fail);
            assert_eq!(completion.wait().await.is_err(), fail);
        }
    }
}
