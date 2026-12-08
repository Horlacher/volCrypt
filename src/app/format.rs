use crate::actions::{FormatOptions, LuksVersion};
use crate::benchmark;

#[derive(Debug, Clone)]
pub struct FormatState {
    pub partitions: Vec<String>,
    pub selected: usize,
    pub version: LuksVersion,
    pub options: FormatOptions,
    pub recommendation: Option<benchmark::Recommendation>,
    pub benchmark: Option<benchmark::Benchmark>,
    pub warning: Option<String>,
    pub error: Option<String>,
}
