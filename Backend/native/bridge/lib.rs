//! Flow uses the local redirector and stream API only. Installation and
//! version checks belong to Backend/service.py.
use pyo3::prelude::*;

mod server {
    mod base;
    mod local_redirector;
    pub use local_redirector::{LocalRedirector, start_local_redirector};
}
mod stream;
pub mod task;
mod util;

#[pymodule]
mod mitmproxy_rs {
    use super::*;

    #[pymodule]
    mod local {
        #[pymodule_export]
        use crate::server::{LocalRedirector, start_local_redirector};
    }

    #[pymodule_export]
    use crate::stream::Stream;

    #[pymodule_init]
    fn init(module: &Bound<'_, PyModule>) -> PyResult<()> {
        module.py().import("mitmproxy_macos")?;
        Ok(())
    }
}
