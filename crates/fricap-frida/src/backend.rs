use anyhow::Result;
use serde::{Deserialize, Serialize};
use tokio::sync::mpsc;

use crate::config::CaptureSessionOptions;
use crate::events::AgentEvent;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SessionRuntimeEvent {
    Agent(#[serde(skip)] AgentEventWrapper),
    ProcessAttached { pid: u32, name: String },
    ProcessSpawned { pid: u32, identifier: String },
    ProcessDetached { pid: u32, reason: String },
    StateNotice { message: String },
    Stopped { reason: String },
    Failed { error: String },
}

#[derive(Debug, Clone)]
pub struct AgentEventWrapper(pub AgentEvent);

impl Default for AgentEventWrapper {
    fn default() -> Self {
        Self(AgentEvent::AgentReady)
    }
}

/// Control handle to a live capture backend session.
pub trait CaptureHandle: Send + Sync {
    /// Performs `gracefulDetach` RPC + unload + detach cleanly.
    fn stop(&self) -> Result<()>;
    /// Lists currently attached PIDs.
    fn attached_pids(&self) -> Vec<u32>;
}

/// Backend abstraction allowing real Android Frida devkit injection and
/// host-side mock/replay sessions to share the exact same daemon pipeline.
pub trait CaptureBackend: Send + Sync {
    fn name(&self) -> &'static str;
    fn start(
        &self,
        options: CaptureSessionOptions,
        agent_js: String,
        memscan_js: Option<String>,
        custom_scripts_js: Vec<(String, String)>,
        tx: mpsc::UnboundedSender<SessionRuntimeEvent>,
    ) -> Result<Box<dyn CaptureHandle>>;
}
