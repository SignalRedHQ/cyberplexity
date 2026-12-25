---
name: ai-ml-security
description: Audit code where a language model, its artifacts, its memory or its tools participate in a trust-sensitive decision, using disclosed AI/ML advisories and library documentation as reference. A keyword is a lead, not a finding.
---

# AI, LLM and agent security

This lens fits the whole fast-moving AI stack: MCP servers and clients, inference servers and model gateways, LLM proxies and routers, agent frameworks, RAG and vector services, and guardrail or firewall layers. These projects share a small set of libraries and crates, so the same defect often repeats across many of them and lives as much in a pinned dependency as in the project's own code (see "Shared dependencies and transitive risk").

Audit model-driven code for one shape of defect: **untrusted content reaches a model, its memory or its tools, and from there gains authority, discloses data, or drives a sink that the content's author could not reach directly.** Prompt injection by itself is not a finding. A finding names the attacker, the affected principal, the execution identity, the resource and exact action, the authority used, and the observable impact, and points to the deterministic code boundary that is missing or wrong.

A guardrail written in a prompt is not a security boundary. Only deterministic checks count: resource-scoped authorization, tenant and ACL filters in the query itself, isolation, intent binding, constrained credentials, and allowlists the executor actually enforces. Model output, retrieved documents, tool results, MCP responses, memory records and tool descriptions are all untrusted input.

## Model before hunting

1. **Trust and principals.** Who can write each source the model ingests (prompts, RAG corpus, indexed pages, files, issues, emails, tool output, memory)? Whose session consumes it? What identity and credentials does the agent act under when it calls a tool? A user intentionally using their own authority is not a delegation defect merely because a model carries it out.
2. **Assets.** Other tenants' data and conversations, private source, credentials and keys in prompt context, the system prompt only where it itself grants access, durable memory, spend and quota, and the host or sandbox the agent runs on.
3. **Surface.** Split a large target by retrieval, memory, tool dispatch, MCP server/client, model-artifact loading, and output rendering, and trace each `untrusted content → model/memory → capability/authority/sink` path.

## What to trace

- **Model and artifact loading.** Every load of a model, checkpoint, adapter, tokenizer, dataset or config: `torch.load`/`pickle` on an untrusted file executes code; `trust_remote_code=True` and `from_pretrained` with remote custom code run attacker code on load; `allow_dangerous_deserialization`/`allow_dangerous_code` in LangChain and similar flags re-enable pickle or `exec`. Check that artifacts are pinned by digest across download, cache, update, rollback and offline import, and that a cache path cannot be traversed or poisoned. Prefer `safetensors`; flag any code path that falls back to pickle.
- **Tool-argument injection to a sink.** Model-produced arguments reach SQL, shell, filesystem, a URL fetch (SSRF), a template, or a privileged API without handler-side validation. Treat the tool schema as input parsing, then follow each field to the sink. Structured output constrains shape, not authorization, safe paths, safe URLs or query semantics.
- **Excessive agency and confused deputy.** The agent uses a broad service credential while the tool handler never re-checks the requesting principal's permission on the named resource. Verify both the effective identity and whether the caller could perform that exact operation through the normal product interface. A shared credential with enforced per-user query scope is not a defect.
- **Action and approval binding.** A user approves one described action, but execution can use mutated arguments, a different resource or principal, a later model turn, a retry or a resumed session. Binding must cover the normalized tool name, the complete argument object, the requester, the target, any amount and expiry, and batch membership. Attacker-controlled content that causes a side effect under a victim's valid authority, without the victim's intentional request, is an action-binding failure even when generic authorization would permit it.
- **RAG, retrieval and memory.** Indirect injection where an attacker-writable document enters another principal's context; cross-session or cross-tenant bleed when history, embeddings, retrieval results or prompt caches are keyed too broadly (check the tenant/ACL filter in the query and in every cache key, not a field stored on the object); persistent memory poisoning where low-trust observations become durable instructions or facts that later shape a privileged task.
- **Prompt assembly and role confusion.** String concatenation, untyped history, caller-controlled role fields, and serialization round trips that let untrusted text impersonate a system message, a prior turn, a tool result, a policy or a memory record. Confirm the forged provenance changes a deterministic trust decision or reaches a real capability.
- **MCP and sub-agents.** Delegated tasks inheriting the full session, credentials or capabilities instead of least authority; routing by attacker-influenceable server names, tool names, request IDs or resource URIs rather than the authenticated connection and the outstanding request; tool descriptions, resource metadata or schemas from a peer trusted as policy. Metadata may guide the model; it cannot grant capability — find the authoritative allowlist, server-identity check and handler authorization.
- **Generated-code execution.** Every evaluator, interpreter, notebook, `code_interpreter`, `PythonREPL`, `eval`/`exec` or process call that receives model-generated code or expressions, including preview and validation steps. Execution must wait for the trust decision on the exact artifact and run in a sandbox with no host files, no open network and no service credentials.
- **Insecure output rendering.** Model or tool output reaching an HTML, Markdown, template, URL or command sink without that sink's encoding and policy, including terminal ANSI/control sequences and each stored or secondary view (logs, admin pages, exports) that must re-encode for its own context. Renderer behavior outside the repository makes a candidate `needs_validation`.
- **Guardrail, scanner and filter completeness.** When the project *is* the security control — a prompt-injection, PII, secret, code, toxicity or relevance scanner, a sanitizer, an allow/deny classifier or a policy filter — the defect is usually a bypassable or incomplete check, not an absent one. Read the decision loop and look for: returning allow/deny on the *first* matching block, language, URL or pattern while later items go uninspected; content that is stripped, truncated (head/tail only, dropping the middle), decoded or normalized *before* classification so the risky part is never scored; per-block or per-item checks that leave surrounding or sibling content unchecked; redaction or replacement that rewrites only the first occurrence while later copies survive; case, Unicode, whitespace or encoding folding the check misses but the protected sink still honours; and controls that are default-off or that a request can suppress. The finding is the concrete input that reaches the protected sink still carrying the disallowed content; a model-classifier blind spot alone is a lead until that reaching-input is shown.
- **Disclosure and data egress.** Assembled context that contains credentials, another user's data, private source or access-granting policy values, exposed through user-influenced output; and every destination the context is sent to — external provider calls, prompt/completion traces (LangSmith, telemetry), evaluation sets, fine-tuning data, tool arguments — each of which must receive only fields authorized for that reader, with tenant binding, redaction and retention that follows the source record.
- **Auto-approval and workspace config.** Rules that let a tool call run without confirmation must match the canonical form the executor interprets, so command chaining, substitution, option arguments and path aliases cannot slip past a prefix or pattern match; input the matcher cannot parse must require confirmation. Agent settings, hooks, tool/server definitions and instruction files read from a repository or workspace must not, before the user's trust decision for that workspace, start a process, widen permissions, change endpoints or credentials, or enter the prompt as instruction.
- **Resource and cost.** A bounded request that can enqueue repeated spend, sends, mutations or external API work without a per-request budget, per-action authorization, cancellation or idempotency. Prove it from code-level accounting and a locally bounded loop — never by exhausting a live service.

## Framework defaults and versions

Judge the *effective* value a deployment resolves, not the library's documented default. A safe default is not a finding; a config that overrides it to an unsafe value, or a deployment that reaches an unsafe default with untrusted input, is. Check the library version too, for behaviours that changed between releases. Common unsafe defaults and misconfigurations across this stack — confirm each against how the project actually runs:

- **Exposed control surface.** An inference or UI server (vLLM, text-generation-inference, Ollama, Gradio, Streamlit, FastAPI/uvicorn) bound to `0.0.0.0` with no authentication, exposing generation, model management, file or admin endpoints to the network.
- **Gradio / notebook surface.** `share=True` or `auth=None`; file-serving and `/file=` path traversal; a Jupyter or Colab server with no token or password.
- **Debug and reload.** Flask/FastAPI debug mode or the Werkzeug console reachable; verbose error pages that leak the prompt, keys or stack.
- **Unsafe deserialization.** `pickle`, `torch.load`, `yaml.load` without a safe loader, or `allow_dangerous_*` enabled; `trust_remote_code=True` and tokenizer/chat-template auto-execution in `transformers`.
- **Cross-origin and CSRF.** `allow_origins=["*"]` combined with credentials; CSRF disabled on state-changing or tool-invoking routes.
- **Secrets and telemetry.** API keys shipped in a client bundle; prompt and completion tracing (LangSmith and similar) sending context off by default; model or dataset downloads over plain HTTP or without a pinned digest.
- **Dashboards and stores left open.** Ray dashboard, MLflow, a metrics endpoint, or a Redis / vector database with no auth; LangServe `/playground` and arbitrary-chain invoke; an MCP client that auto-approves tool definitions.
- **Runtime isolation.** The agent or a generated-code tool running as root, with host paths mounted or service credentials in the environment, instead of a sandbox.

## Shared dependencies and transitive risk

Much of the ecosystem's real exposure is in libraries, not application code. A single package — an MCP SDK, an LLM-client or proxy library, a schema or template engine, a serialization or archive crate, a tokenizer or model-hub client — is used across hundreds of AI projects, so one flaw or one pinned-old version repeats everywhere.

- Read the dependency manifests and lockfiles (`package.json`/lockfile, `requirements.txt`/`poetry.lock`/`uv.lock`, `Cargo.toml`/`Cargo.lock`, `go.mod`) and note the version actually resolved, direct and transitive.
- A known advisory against a resolved version is a finding when the vulnerable code is reachable from this project's AI surface — a request handler, a tool dispatcher, a document or model loader, a template render. Trace reachability; a dependency present but never on a live path is lower priority, not a confirmed issue.
- A dependency pinned behind a security release, or a range that still resolves to a vulnerable version, is worth reporting even when the project's own code is clean: the fix is a bump, and the same stale pin recurs across sibling projects.
- When the same library appears in the reviewed project and in comparable AI projects, a vector disclosed against it elsewhere is a direct hypothesis to test here.

## Transferring vectors from comparable projects

Projects of the same kind repeat the same defects. Identify which category the target belongs to, then test the vectors that category is known for before assuming this code is different. Treat each as a hypothesis to confirm against this code's own guards, not a finding.

- **MCP servers and clients** — tool-argument injection to a sink, trust inheritance across delegation, server/tool identity confusion, metadata-as-policy, auto-approved tool definitions.
- **Inference and model servers** — open network binding and missing auth, model-management and file endpoints, unsafe artifact loading, template or path traversal in a serving route.
- **LLM proxies, gateways and routers** — SSRF to attacker-chosen upstreams, key and tenant isolation across routed requests, header or body passthrough that leaks credentials, cache keys shared across tenants.
- **Agent frameworks** — excessive agency and confused-deputy tool calls, generated-code execution without a sandbox, action-binding and approval bypass, workspace-supplied configuration trusted before the user's decision.
- **RAG and vector services** — indirect injection through ingested content, cross-tenant retrieval and cache bleed, persistent memory poisoning.
- **Guardrail, moderation and firewall layers** — filters that miss on streaming, retry, fallback-model or error paths, or that evaluate a form other than what the model consumes; caller parameters that disable the control.

A disclosure against one project in a category is a lead to check in every other project of that category, including this one. Search the category and the mechanism (for example "MCP server tool argument injection", "LLM gateway SSRF upstream"), not the project name alone.

## Using public sources

Research supplies ideas and confirms library behavior; it is never proof about this code. When the research tool is offered, search by mechanism, library and version — not by the reviewed project's name alone:

- Attack-class references: the OWASP Top 10 for LLM and generative AI at genai.owasp.org and owasp.org; MITRE ATLAS at atlas.mitre.org.
- Disclosed AI/ML vulnerabilities: huntr.com write-ups, on github.com the GitHub Advisory Database and project security advisories, and osv.dev for affected versions.
- Library and model behavior: docs.langchain.com and the model-hub and library documentation at huggingface.co.

Search for the concrete pattern you saw ("langchain allow_dangerous_deserialization pickle load", "transformers trust_remote_code from_pretrained", "gradio file read endpoint"). If a public advisory already describes the same issue in this same codebase and version, it is known, not new — say so and cite it. A comparable disclosure in another AI project is a hypothesis to test against this code's own guards, not a confirmed finding here.
