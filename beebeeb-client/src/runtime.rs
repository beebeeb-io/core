use std::{future::Future, io, sync::Arc};

pub struct ClientRuntime {
    runtime: Arc<Owned>,
}

/// The last one to let go may be one of its own tasks, or the main thread of an app. Tokio panics in the first and waits in the second, so it
/// ends without waiting.
struct Owned(Option<tokio::runtime::Runtime>);

impl std::ops::Deref for Owned {
    type Target = tokio::runtime::Runtime;

    fn deref(&self) -> &Self::Target {
        self.0.as_ref().expect("taken only in drop")
    }
}

impl Drop for Owned {
    fn drop(&mut self) {
        if let Some(runtime) = self.0.take() {
            runtime.shutdown_background();
        }
    }
}

impl ClientRuntime {
    #[cfg(feature = "runtime-multi-thread")]
    pub fn multi_thread() -> io::Result<Self> {
        tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .map(|runtime| Self {
                runtime: Arc::new(Owned(Some(runtime))),
            })
    }

    pub fn lightweight() -> io::Result<Self> {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map(|runtime| Self {
                runtime: Arc::new(Owned(Some(runtime))),
            })
    }

    pub fn block_on<F: Future>(&self, future: F) -> F::Output {
        self.runtime.block_on(future)
    }

    pub fn handle(&self) -> tokio::runtime::Handle {
        self.runtime.handle().clone()
    }

    /// Whether spawned tasks run on their own. On the lightweight runtime
    /// they run only while a `block_on` call is in progress.
    pub fn runs_tasks_alone(&self) -> bool {
        self.runtime.handle().runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread
    }
}

impl Clone for ClientRuntime {
    fn clone(&self) -> Self {
        Self {
            runtime: self.runtime.clone(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::ClientRuntime;

    #[test]
    fn only_the_multi_thread_runtime_runs_tasks_alone() {
        assert!(!ClientRuntime::lightweight().unwrap().runs_tasks_alone());
        #[cfg(feature = "runtime-multi-thread")]
        assert!(ClientRuntime::multi_thread().unwrap().runs_tasks_alone());
    }
}
