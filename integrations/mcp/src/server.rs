//! MCP glue: tool discovery and tool calls. The SDK owns the protocol.

use crate::runner::{self, Outcome};
use crate::tools;
use rmcp::ServerHandler;
use rmcp::model::{
    CallToolRequestParams, CallToolResponse, CallToolResult, Implementation, ListToolsResult,
    PaginatedRequestParams, ServerCapabilities, ServerConfig, Tool, ToolAnnotations,
};
use rmcp::service::RequestContext;
use rmcp::{ErrorData, RoleServer};
use serde_json::json;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;
use tokio::sync::{Semaphore, watch};

/// One running request plus at most eight waiting for the single Core slot.
const MAX_PENDING: usize = 9;

const LIMITATIONS: [&str; 4] = [
    "Textual evidence only: results are advisory output of HORIZON-PQ, not a security verdict.",
    "Exit status 0 and a clean or passing result are not proof that a system is secure.",
    "A scan reports only what the evaluated files contain; skipped entries are not evaluated.",
    "The host agent may transmit these results to its model provider.",
];

pub struct Config {
    pub root: PathBuf,
    pub binary: PathBuf,
    pub tool_version: String,
    pub timeout: Duration,
    pub max_output: usize,
}

pub struct Shared {
    pub cfg: Config,
    pub slot: Semaphore,
    pub pending: AtomicUsize,
    pub shutdown: watch::Sender<bool>,
}

#[derive(Clone)]
pub struct Hpq(pub Arc<Shared>);

struct PendingGuard<'a>(&'a AtomicUsize);
impl Drop for PendingGuard<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

fn to_result(cfg: &Config, o: Outcome) -> CallToolResponse {
    let v = json!({
        "tool_version": cfg.tool_version,
        "exit_code": o.exit_code,
        "execution_status": o.status,
        "stdout": o.stdout,
        "stderr": o.stderr,
        "truncated": o.truncated,
        "limitations": LIMITATIONS,
        "message": o.message,
    });
    if o.status == "completed" {
        CallToolResult::structured(v)
    } else {
        CallToolResult::structured_error(v)
    }
    .into()
}

fn tool_def(t: &tools::Tool) -> Tool {
    let ann = ToolAnnotations::new()
        .read_only(true)
        .destructive(false)
        .idempotent(true)
        .open_world(false);
    Tool::new(t.name, t.description, tools::input_schema(t)).with_annotations(ann)
}

impl ServerHandler for Hpq {
    fn get_info(&self) -> ServerConfig {
        let mut info = ServerConfig::new(ServerCapabilities::builder().enable_tools().build());
        info.server_info = Implementation::new("horizon-pq-mcp", env!("CARGO_PKG_VERSION"));
        info.instructions = Some(
            "Read-only HORIZON-PQ tools. Results are textual, advisory evidence, never a security verdict; \
             check execution_status before using stdout."
                .into(),
        );
        info
    }

    async fn list_tools(
        &self,
        _request: Option<PaginatedRequestParams>,
        _context: RequestContext<RoleServer>,
    ) -> Result<ListToolsResult, ErrorData> {
        Ok(ListToolsResult {
            tools: tools::TOOLS.iter().map(tool_def).collect(),
            ..Default::default()
        })
    }

    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        context: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, ErrorData> {
        let sh = &*self.0;
        let Some(tool) = tools::find(&request.name) else {
            return Err(ErrorData::invalid_params("unknown tool", None));
        };
        let argv = match tools::build_argv(tool, request.arguments.as_ref(), &sh.cfg.root) {
            Ok(a) => a,
            Err(why) => {
                return Ok(to_result(
                    &sh.cfg,
                    Outcome::failed("invalid_arguments", why),
                ));
            }
        };
        if sh.pending.fetch_add(1, Ordering::SeqCst) >= MAX_PENDING {
            sh.pending.fetch_sub(1, Ordering::SeqCst);
            return Ok(to_result(
                &sh.cfg,
                Outcome::failed("busy", "too many pending requests; retry later"),
            ));
        }
        let _guard = PendingGuard(&sh.pending);
        let mut down = sh.shutdown.subscribe();
        let cancel = async {
            tokio::select! {
                _ = context.ct.cancelled() => {}
                _ = down.wait_for(|v| *v) => {}
            }
        };
        tokio::pin!(cancel);
        let permit = tokio::select! {
            p = sh.slot.acquire() => p,
            _ = &mut cancel => return Ok(to_result(&sh.cfg, Outcome::failed("execution_failure", "the request was cancelled or the server is shutting down"))),
        };
        let _permit = permit.map_err(|_| ErrorData::internal_error("server closed", None))?;
        let o = runner::run(
            &sh.cfg.binary,
            &sh.cfg.root,
            &argv,
            sh.cfg.timeout,
            sh.cfg.max_output,
            cancel,
        )
        .await;
        Ok(to_result(&sh.cfg, o))
    }
}
