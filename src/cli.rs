use clap::Parser;
use std::path::PathBuf;

fn usd_limit(value: &str) -> Result<f64, String> {
    value
        .parse::<f64>()
        .ok()
        .filter(|n| n.is_finite() && *n >= 0.0)
        .ok_or_else(|| "Expected a nonnegative USD amount".to_owned())
}

#[derive(Parser)]
#[command(version, about="Review a project and print JSON. Full mode can run bounded project tests during source-audit validation.",group=clap::ArgGroup::new("run_mode").args(["online","agent","full","decider"]))]
pub struct Cli {
    /// Directory to review
    #[arg(default_value = ".")]
    pub project: PathBuf,
    /// Force a specialist review section (repeatable)
    #[arg(long = "section", value_name = "ID")]
    pub section: Vec<String>,
    /// Skip a specialist section even if the Agent selects it (repeatable)
    #[arg(long = "skip-section", value_name = "ID")]
    pub skip_section: Vec<String>,
    /// Perplexity API project .env file; overrides an inherited key for this run
    #[arg(long, value_name = "FILE.env")]
    pub perplexity_env_file: Option<PathBuf>,
    /// Include another source extension for text checks and indexing (repeatable)
    #[arg(long, value_name = "EXT")]
    pub include_extension: Vec<String>,
    /// Test evidence JSON
    #[arg(long)]
    pub results: Option<PathBuf>,
    /// Rank quality and license issues with Decisions only
    #[arg(long)]
    decider: bool,
    /// Cargo Clippy --message-format=json output
    #[arg(long)]
    pub clippy: Option<PathBuf>,
    /// Ruff check --output-format=json output
    #[arg(long)]
    pub ruff: Option<PathBuf>,
    /// Cargo metadata --format-version 1 JSON for locked package licenses
    #[arg(long)]
    pub cargo_metadata: Option<PathBuf>,
    /// Write a CycloneDX 1.6 inventory to a new JSON file
    #[arg(long)]
    pub sbom: Option<PathBuf>,
    /// Approved license declaration, repeat for each exact expression
    #[arg(long)]
    pub allow_license: Vec<String>,
    /// Carry forward review actions from a previous JSON export
    #[arg(long)]
    pub history: Option<PathBuf>,
    /// Semgrep JSON or SARIF report (repeatable)
    #[arg(long)]
    pub semgrep: Vec<PathBuf>,
    /// CodeQL SARIF report (repeatable)
    #[arg(long)]
    pub codeql: Vec<PathBuf>,
    /// Existing CodeQL database to analyze with local query files
    #[arg(long, requires = "codeql_query", value_name = "DATABASE")]
    pub codeql_database: Option<PathBuf>,
    /// Local CodeQL .ql or .qls query file (repeatable)
    #[arg(long, requires = "codeql_database", value_name = "QUERY")]
    pub codeql_query: Vec<PathBuf>,
    /// Snyk JSON or SARIF report (repeatable)
    #[arg(long)]
    pub snyk: Vec<PathBuf>,
    /// npm audit --json report (repeatable)
    #[arg(long = "npm-audit")]
    pub npm_audit: Vec<PathBuf>,
    /// pnpm audit --json report (repeatable)
    #[arg(long = "pnpm-audit")]
    pub pnpm_audit: Vec<PathBuf>,
    /// RustSec cargo audit --json report (repeatable)
    #[arg(long = "cargo-audit")]
    pub cargo_audit: Vec<PathBuf>,
    /// Optional JSON execution receipts for imported scanner reports
    #[arg(long, value_name = "FILE.json")]
    pub scanner_execution: Option<PathBuf>,
    /// Local retrieval JSON from scripts/local_sources.py query; attached after API calls
    #[arg(long, value_name = "FILE.json")]
    pub local_research: Option<PathBuf>,
    /// Review objective shared with Perplexity planning and threat analysis (UTF-8, up to 8 KiB)
    #[arg(long, value_name = "FILE.txt")]
    pub audit_brief: Option<PathBuf>,
    /// Limit iterative area selection by prefix (repeatable). Other stages can still read and share files outside these paths.
    #[arg(long, value_name = "PATH", requires = "full")]
    pub audit_focus_prefix: Vec<String>,
    /// Exclude prefixes from iterative source selection (repeatable). Other stages can still read and share these files.
    #[arg(long, value_name = "PATH", requires = "full")]
    pub audit_exclude_prefix: Vec<String>,
    /// Public project role/description to share with Perplexity for peer research (up to 500 characters)
    #[arg(long, value_name = "TEXT")]
    pub project_description: Option<String>,
    /// Skip the iterative Perplexity source audit in full mode
    #[arg(long, requires = "full", conflicts_with_all = ["audit_resume", "audit_focus_prefix", "audit_exclude_prefix"])]
    pub audit_quick: bool,
    /// Minutes available to the iterative source audit (0 means no time limit)
    #[arg(long, requires = "full", default_value_t = 60)]
    pub audit_max_minutes: u32,
    /// Stop new Perplexity requests at this known cost in USD. Zero blocks requests.
    #[arg(long, default_value_t = 20.0, value_parser = usd_limit)]
    pub audit_max_usd: f64,
    /// Resume from a local <prefix>-state.json ledger and its sibling baseline.
    /// The launcher may still run preprocessing before invoking this binary.
    #[arg(long, value_name = "STATE.json", requires = "full", conflicts_with_all = [
        "dashboard_from_report", "research_refresh_from_report",
        "breachloom_from_report", "breachloom_results_from_report", "source_trace_from_report",
        "threat_context_from_report", "threat_synthesis_from_report",
    ])]
    pub audit_resume: Option<PathBuf>,
    /// Source audit waves to run (0 continues until another budget or no progress)
    #[arg(long, requires = "full", default_value_t = 6)]
    pub audit_max_waves: u32,
    /// Source areas per wave
    #[arg(long, requires = "full", default_value_t = 12)]
    pub audit_areas_per_wave: u32,
    /// Per-run Perplexity request cap for source audit (0 means no cap)
    #[arg(long, requires = "full", default_value_t = 0)]
    pub audit_max_requests: u32,
    /// Initial source-audit lens; later waves rotate through the remaining lenses
    #[arg(long, requires = "full", value_parser = ["auth", "input", "state", "secrets", "business", "cross_service"])]
    pub audit_initial_lens: Option<String>,
    /// Perplexity context tools for each source-audit wave: all, none, or a comma list of
    /// embeddings, search, research, semgrep, decisions, routing, cache ('-name' removes one)
    #[arg(long, requires = "full", default_value = "all", value_name = "LIST")]
    pub audit_perplexity_tools: String,
    /// Source areas audited at once within a wave
    #[arg(long, requires = "full", default_value_t = 4, value_parser = clap::value_parser!(u32).range(1..=16))]
    pub audit_parallel_areas: u32,
    /// Main source-audit model that maps, challenges and reviews each area
    #[arg(long, requires = "full", value_name = "MODEL")]
    pub audit_model: Option<String>,
    /// Cheaper model for discovery passes; the main model challenges and reviews
    #[arg(long, requires = "full", value_name = "MODEL")]
    pub audit_scout_model: Option<String>,
    /// Model for the final significance review; defaults to the source-audit model
    #[arg(long, requires = "full", value_name = "MODEL")]
    pub audit_final_model: Option<String>,
    /// Model for the challenge/verification pass; defaults to the source-audit model
    #[arg(long, requires = "full", value_name = "MODEL")]
    pub audit_challenge_model: Option<String>,
    /// Drop re-billed assistant reasoning/text from each tool-loop round (on a fixed budget the cheaper rounds buy more coverage; measured: higher recall, not lower total cost)
    #[arg(long, requires = "full")]
    pub audit_trim_history: bool,
    /// Source-audit validation engine after a wave
    #[arg(long, requires = "full", default_value = "auto", value_parser = ["auto", "none", "local", "sandbox", "breachloom"])]
    pub audit_validation: String,
    /// Seconds available to wave validation
    #[arg(long, requires = "full", default_value_t = 180)]
    pub audit_validation_seconds: u32,
    /// Pinned Git commit for optional Perplexity Sandbox validation
    #[arg(long, requires = "full")]
    pub audit_github_ref: Option<String>,
    /// Repository owner/name for optional Perplexity Sandbox validation
    #[arg(long, requires = "full")]
    pub audit_github_repo: Option<String>,
    /// Breachloom project ID for optional authorized validation
    #[arg(long, requires = "full")]
    pub audit_breachloom_project_id: Option<String>,
    /// Reviewed Breachloom launch payload for optional authorized validation
    #[arg(long, requires = "full")]
    pub audit_breachloom_payload: Option<PathBuf>,
    /// Breachloom API base URL for optional authorized validation
    #[arg(long, requires = "full")]
    pub audit_breachloom_base_url: Option<String>,
    /// Run bundled Semgrep queries to map routes, role checks, sinks and taint paths
    #[arg(long)]
    pub threat_analysis: bool,
    /// Compatibility flag: Agent threat reviews already plan focused Semgrep queries
    #[arg(long, requires = "threat_analysis")]
    pub agent_threat_queries: bool,
    /// Compatibility flag: Agent threat reviews already synthesize threat hypotheses
    #[arg(long, requires = "threat_analysis")]
    pub agent_threat_synthesis: bool,
    /// Share bounded source excerpts and README text with Perplexity threat synthesis
    #[arg(long, requires = "threat_analysis")]
    pub agent_code_context: bool,
    /// Let Perplexity inspect selected source and API-spec files with bounded read-only tools
    #[arg(long, requires = "threat_analysis")]
    pub agent_repository_tools: bool,
    /// Write the selected threat source excerpts to a new local JSON file for review
    #[arg(long, value_name = "FILE.json")]
    pub threat_context_preview: Option<PathBuf>,
    /// Re-select threat source excerpts from an existing report without rescanning
    #[arg(
        long,
        requires = "threat_context_preview",
        conflicts_with = "threat_analysis",
        value_name = "FILE.json"
    )]
    pub threat_context_from_report: Option<PathBuf>,
    /// Refresh Agent threat hypotheses from an existing report with one API call
    #[arg(
        long,
        requires = "agent",
        conflicts_with = "threat_analysis",
        value_name = "FILE.json"
    )]
    pub threat_synthesis_from_report: Option<PathBuf>,
    /// Refresh named public write-up sources in an existing review without rescanning
    #[arg(long, conflicts_with = "threat_analysis", value_name = "FILE.json")]
    pub research_refresh_from_report: Option<PathBuf>,
    /// Focused public Search query for --research-refresh-from-report (repeatable)
    #[arg(long, requires = "research_refresh_from_report", value_name = "QUERY")]
    pub research_query: Vec<String>,
    /// Trace existing attack hypotheses through source with bounded read-only Agent tools
    #[arg(
        long,
        requires = "agent",
        conflicts_with = "threat_analysis",
        value_name = "FILE.json"
    )]
    pub source_trace_from_report: Option<PathBuf>,
    /// Trace one zero-based attack hypothesis from an existing report
    #[arg(long, requires = "source_trace_from_report", value_parser=clap::value_parser!(u8).range(0..=19))]
    pub source_trace_idea_index: Option<u8>,
    /// Run a reviewed JSON Semgrep query plan without a Perplexity call
    #[arg(
        long,
        requires = "threat_analysis",
        conflicts_with = "agent_threat_queries",
        value_name = "FILE.json"
    )]
    pub threat_query_plan: Option<PathBuf>,
    /// Write bounded partner-context-v1 JSON for Breachloom
    #[arg(long, value_name = "FILE.json")]
    pub breachloom_context: Option<PathBuf>,
    /// Generate a Breachloom context from a completed Cyberplexity JSON review without rescanning
    #[arg(long, requires = "breachloom_context", value_name = "FILE.json")]
    pub breachloom_from_report: Option<PathBuf>,
    /// Render an existing Cyberplexity JSON review as a self-contained dashboard
    #[arg(long, requires = "dashboard", value_name = "FILE.json")]
    pub dashboard_from_report: Option<PathBuf>,
    /// Existing Breachloom scope version ID for the launch payload
    #[arg(long, requires = "breachloom_context")]
    pub breachloom_scope: Option<String>,
    /// Authorized primary URL in the existing Breachloom scope
    #[arg(long, requires = "breachloom_context")]
    pub breachloom_url: Option<String>,
    /// Existing Breachloom credential set ID for a testing identity (repeatable)
    #[arg(long, requires = "breachloom_context", value_name = "UUID")]
    pub breachloom_credential_set_id: Vec<String>,
    /// Import a read-only Breachloom validation export for this review
    #[arg(long, value_name = "FILE.json")]
    pub breachloom_results: Option<PathBuf>,
    /// Attach a Breachloom validation export to a completed review without rescanning
    #[arg(long, requires = "breachloom_results", value_name = "FILE.json")]
    pub breachloom_results_from_report: Option<PathBuf>,
    /// Read-only GitHub connector context from the same Perplexity API Project
    #[arg(long, requires = "github_repo")]
    pub github_connector: bool,
    /// Repository owner/name to inspect with the Project GitHub connector
    #[arg(long, requires = "github_connector")]
    pub github_repo: Option<String>,
    /// Search documentation
    #[arg(long)]
    online: bool,
    /// Plan and summarize with Agent, research with Search and select checks with Decisions
    #[arg(long)]
    agent: bool,
    /// Add Context documentation, automatic model routing and a multilingual source index to Agent mode
    #[arg(long)]
    full: bool,
    /// Use an uploaded Project skill manifest instead of bundled inline skills
    #[arg(
        long,
        requires = "run_mode",
        conflicts_with_all = ["online","decider"],
        value_name = "FILE"
    )]
    pub skills: Option<PathBuf>,
    /// Send raw source windows from all included languages to Perplexity Embeddings instead of syntax counts
    #[arg(long, requires = "full", conflicts_with_all=["agent","online","decider"])]
    pub embed_source: bool,
    /// Documentation pages to request in full mode
    #[arg(long,requires="full",conflicts_with_all=["agent","online","decider"],value_parser=clap::value_parser!(u8).range(1..=10))]
    pub context_limit: Option<u8>,
    /// Bypass local and provider documentation caches
    #[arg(long,requires="full",conflicts_with_all=["agent","online","decider"])]
    pub refresh_context: bool,
    /// Maximum distinct search requests (up to 20 results each)
    #[arg(long,default_value_t=3,value_parser=clap::value_parser!(u8).range(1..=8))]
    pub search_batches: u8,
    /// Write an additional standalone HTML report
    #[arg(long, value_name = "FILE.html")]
    pub dashboard: Option<PathBuf>,
}
impl Cli {
    pub fn mode(&self) -> &'static str {
        if self.decider {
            "decider"
        } else if self.full {
            "full"
        } else if self.agent {
            "agent"
        } else if self.online {
            "online"
        } else {
            "offline"
        }
    }
}
