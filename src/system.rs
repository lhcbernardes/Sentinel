//! Processor and memory use of the machine, for the dashboard.
use serde::Serialize;
use sysinfo::System;

#[derive(Debug, Clone, Copy, Default, Serialize)]
pub struct SystemUsage {
    pub cpu_percent: f32,
    pub memory_used: u64,
    pub memory_total: u64,
}

pub struct SystemMonitor {
    system: parking_lot::Mutex<System>,
}

impl Default for SystemMonitor {
    fn default() -> Self {
        Self {
            system: parking_lot::Mutex::new(System::new()),
        }
    }
}

impl SystemMonitor {
    /// Processor use is measured between two calls.
    pub fn sample(&self) -> SystemUsage {
        let mut system = self.system.lock();
        system.refresh_cpu();
        system.refresh_memory();
        SystemUsage {
            cpu_percent: system.global_cpu_info().cpu_usage(),
            memory_used: system.used_memory(),
            memory_total: system.total_memory(),
        }
    }
}
