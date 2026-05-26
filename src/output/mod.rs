pub mod json;
pub mod terminal;

use crate::analyzer::taint::Finding;
use crate::error::Result;

pub trait Reporter {
    fn report(&self, findings: &[Finding], entry_point: &str) -> Result<()>;
}
