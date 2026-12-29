//! `va serve` — the Virtual-Agent session facade.
//!
//! A JSON-RPC 2.0 NDJSON service over stdio, wire-compatible with
//! `a4aa.v1`: hosts keep one `va serve` child per process and speak the
//! same session/open|prompt|cancel|close protocol they would to
//! `a4aa serve` — except session/open names a registry *selector*
//! (`profile` or `binding`, plus an optional `patch` merged into that
//! profile) instead of carrying a raw AgentSpec. Virtual-Agent resolves
//! the selector through awp against the custody store, pins the resolved
//! spec's content hash into the response (`custody`), and relays
//! everything else verbatim — events, permission requests and
//! cancellation flow through untouched, so uncertain-effect and
//! fail-closed semantics survive the extra hop intact.
//!
//! For agents without a streaming lane the facade is also where a
//! run-to-completion execution can be expressed as a streaming session;
//! synthesis arrives with the executor lane — the relay does not
//! fabricate traffic it cannot substantiate.
//!
//! A binding selector with a fallback chain turns session/open into a
//! failover relay: candidates are tried in order and a failed open hands
//! off to the next candidate before the host sees an answer. Downstream
//! attempts carry relay-minted ids so a retried open never surfaces as a
//! duplicate response; the single visible answer pins the custody of the
//! candidate that actually serves.
//!
//! Failover continues past establishment: a turn failure marked
//! `retryable` with a certain non-effect replays the prompt onto the
//! next candidate. Failures whose effect is *uncertain* — the request
//! may already have executed — stay fail-closed by default so a replay
//! cannot double-bill or duplicate work. A host running an idempotent,
//! read-only workload (for example a publication audit whose verdict is
//! sealed and deduplicated downstream) declares `replayUncertain` on
//! session/open; the flag rides the session across every failover hop
//! and lets an uncertain mid-run death — agent exit, transport loss —
//! hand the prompt to the next candidate instead of dying. The flag is
//! relay-local metadata and never reaches the downstream spec.
//!
//! A failover never strands what it leaves behind: the superseded
//! downstream session is closed best-effort once a candidate answers,
//! and retired ids keep a bounded relabel alias so late events still
//! land under the id the host knows.
//!
//! Resumable sessions are *addressed*, not tokenized: an open result
//! pins `sessionAddress` — `{agent, session}`, the owning agent's id
//! plus the session's native id inside that agent's own store — and a
//! host resumes by handing that same address back as `resume`. The
//! address is owner-scoped end to end: only candidates of the minting
//! agent ever receive it, so a foreign `session/open` can never refuse
//! on someone else's session id. A same-agent mid-run failover
//! re-attaches the superseded session's own native id; a foreign
//! candidate opens fresh and the verbatim prompt replay carries the
//! work. A stale-address refusal downgrades the candidate that holds
//! it to a fresh open once before the chain advances.

use crate::{fnv1a_hex, Error, Result, Store};
use serde_json::{Map, Value};
use std::collections::{HashMap, HashSet, VecDeque};
use std::io;
use std::io::{BufRead, BufReader, Write};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc;

/// Trusted launch settings supplied by the host, never by a session request.
#[derive(Default, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Runtime {
    pub adapter_program: Option<std::path::PathBuf>,
}

/// The custody record pinned onto a session/open result: which selector
/// produced the spec and what content the session actually runs.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct Custody {
    pub selector: String,
    /// The profile that materialized the serving spec. For a binding
    /// that failed over this names the candidate that answered, not the
    /// declared primary.
    pub profile: String,
    #[serde(rename = "specHash")]
    pub spec_hash: String,
    #[serde(rename = "registryHash")]
    pub registry_hash: String,
    /// The relay build that resolved and served this session — run
    /// records pin it so a failure can always be read against the exact
    /// relay code that produced it.
    #[serde(rename = "vaVersion")]
    pub va_version: &'static str,
}

/// One resolved session/open candidate: the a4aa-shaped open params for
/// one profile in the selector's chain, plus the custody record the
/// session carries when this candidate ends up serving it.
#[derive(Clone)]
pub struct Candidate {
    /// The profile's backing agent id — the owner scope a session
    /// address may be handed to. A resume binding only ever reaches a
    /// candidate of the agent that minted it.
    pub agent: String,
    pub params: Value,
    pub custody: Custody,
}

/// A resumable session is addressed, not tokenized: the agent that owns
/// the local conversation store plus the session's native id inside it.
/// An `{agent, session}` object names the owner explicitly; a bare
/// string is a legacy id whose owner is unknown — it attaches to the
/// first servable candidate only, never broadcast.
enum SessionAddress {
    None,
    Bare(String),
    Owned { agent: String, session: String },
}

fn session_address(params: &Map<String, Value>) -> SessionAddress {
    match params.get("resume") {
        Some(Value::Object(address)) => {
            let agent = address
                .get("agent")
                .and_then(Value::as_str)
                .unwrap_or_default();
            let session = address
                .get("session")
                .or_else(|| address.get("id"))
                .and_then(Value::as_str)
                .unwrap_or_default();
            if agent.is_empty() || session.is_empty() {
                SessionAddress::None
            } else {
                SessionAddress::Owned {
                    agent: agent.to_string(),
                    session: session.to_string(),
                }
            }
        }
        Some(Value::String(id)) if !id.is_empty() => SessionAddress::Bare(id.clone()),
        _ => SessionAddress::None,
    }
}

/// The session/open `resume` value this candidate may receive. An owned
/// address reaches only candidates of the owning agent — every other
/// agent opens fresh, because a foreign session id is guaranteed refuse
/// in its store. A bare id's owner is unknown, so it attaches only to
/// the first servable candidate; a stale refusal downgrades that same
/// candidate to a fresh open instead of propagating the bad address
/// down the chain.
fn candidate_resume(
    address: &SessionAddress,
    candidate_agent: &str,
    first_servable: bool,
) -> Option<String> {
    match address {
        SessionAddress::Owned { agent, session } if agent == candidate_agent => {
            Some(session.clone())
        }
        SessionAddress::Bare(id) if first_servable => Some(id.clone()),
        _ => None,
    }
}

/// Whether a failed session/open names a stale or unsupported resume
/// binding — the remedy is the same candidate opened fresh, not the next
/// candidate carrying the same dead address.
fn stale_session_refusal(error: &Value) -> bool {
    matches!(
        error["data"]["code"].as_str(),
        Some("agent_session_not_found" | "agent_session_resume_unsupported")
    )
}

/// One chain attempt on the hop ledger: the candidate profile and the
/// typed failure it answered with, when the refusal carried one.
fn hop_record(custody: &Custody, error: &Value) -> Value {
    serde_json::json!({
        "profile": custody.profile,
        "stage": error["data"]["stage"].as_str().unwrap_or("session/open"),
        "code": error["data"]["code"].as_str().unwrap_or("untyped"),
    })
}

/// Annotate a terminal chain failure with the attempts count and the
/// per-hop ledger: every candidate tried, in order, with the typed
/// refusal it returned. The ledger records codes only — a candidate's
/// `session/open` refusal never impersonates the failure it is attached
/// to. An empty ledger leaves the error untouched: a chain that never
/// walked past its first refusal is not a chain, and its error passes
/// through as the downstream answered it.
fn annotate_chain_failure(error: &mut Value, attempts: u32, hops: &[Value]) {
    if hops.is_empty() {
        return;
    }
    if let Some(data) = error
        .as_object_mut()
        .map(|e| e.entry("data").or_insert_with(|| serde_json::json!({})))
        .and_then(Value::as_object_mut)
    {
        data.insert("attempts".into(), attempts.into());
        data.insert("hops".into(), hops.to_vec().into());
    }
}

/// Clone a candidate's open params with its resume binding removed —
/// the fresh-open downgrade for a stale session address.
fn params_without_resume(params: &Value) -> Value {
    let mut params = params.clone();
    if let Some(obj) = params.as_object_mut() {
        obj.remove("resume");
    }
    params
}

/// The open params a mid-run failover hands to the next candidate: the
/// declared params minus whatever resume binding the original request
/// carried, plus the superseded session's own address when — and only
/// when — the next candidate belongs to the agent that owns that
/// session's store. A same-agent failover continues the conversation
/// natively; a foreign one gets a fresh open and the verbatim prompt
/// replay carries the work.
fn failover_params(next: &Candidate, superseded_agent: &str, superseded_native: &str) -> Value {
    let mut params = params_without_resume(&next.params);
    if next.agent == superseded_agent && !superseded_native.is_empty() {
        if let Some(obj) = params.as_object_mut() {
            obj.insert(
                "resume".into(),
                Value::String(superseded_native.to_string()),
            );
        }
    }
    params
}

/// Selector targeting either a role binding (with availability & fallback chain)
/// or a single named profile inside the sealed Virtual-Agent registry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Selector<'a> {
    Binding(&'a str),
    Profile(&'a str),
}

/// One in-process candidate resolved from the sealed Virtual-Agent registry,
/// preserving the full `awp::VirtualAgent` runtime (instruction composition,
/// model windows, retry policy, secret resolver) alongside its custody pin.
pub struct ResolvedCandidate {
    pub agent: awp::VirtualAgent,
    pub custody: Custody,
}

/// Resolve `selector` in-process against `store` at the current instant.
pub fn resolve_virtual_chain<F>(
    store: &Store,
    selector: Selector<'_>,
    patch: Option<&awp::ProfilePatch>,
    cooldowns: Option<&awp::CooldownBook>,
    resolve_program: F,
) -> Result<Vec<ResolvedCandidate>>
where
    F: Fn(&str, &awp::Profile) -> Option<std::path::PathBuf>,
{
    resolve_virtual_chain_at(
        store,
        selector,
        patch,
        cooldowns,
        &awp::jiff::Timestamp::now(),
        resolve_program,
    )
}

/// Resolve `selector` in-process against `store` at `now`:
/// - verifies the registry and baseline seals before resolving the snapshot,
/// - filters `availability` (`notBefore` / `notAfter`) and `cooldowns`,
/// - applies optional per-request `patch` overlay without mutating disk,
/// - stamps any host-discovered executable (`resolve_program`, e.g. app-bundle
///   `RuntimeSource`) onto all lane specs before running `check_spec_for_open`,
/// - pins deterministic `Custody` (`selector`, `profile`, declared `specHash`,
///   `registryHash`, `vaVersion`).
pub fn resolve_virtual_chain_at<F>(
    store: &Store,
    selector: Selector<'_>,
    patch: Option<&awp::ProfilePatch>,
    cooldowns: Option<&awp::CooldownBook>,
    now: &awp::jiff::Timestamp,
    resolve_program: F,
) -> Result<Vec<ResolvedCandidate>>
where
    F: Fn(&str, &awp::Profile) -> Option<std::path::PathBuf>,
{
    let (kind, label) = match selector {
        Selector::Binding(id) => ("binding", id),
        Selector::Profile(id) => ("profile", id),
    };
    let (mut doc, registry_hash) = store.load_snapshot()?;
    let profile_ids: Vec<String> = match selector {
        Selector::Binding(id) => {
            let binding = doc
                .bindings
                .get(id)
                .ok_or_else(|| Error::msg(format!("binding not found: {id}")))?;
            std::iter::once(binding.profile().to_string())
                .chain(binding.fallbacks().iter().map(|f| f.profile().to_string()))
                .collect()
        }
        Selector::Profile(id) => vec![id.to_string()],
    };
    if !doc.profiles.contains_key(&profile_ids[0]) {
        return Err(Error::msg(format!("profile not found: {}", profile_ids[0])));
    }
    if let Some(overlay) = patch {
        let overlay_val = serde_json::to_value(overlay).map_err(|e| Error::msg(e.to_string()))?;
        if let Some(overlay_map) = overlay_val.as_object() {
            for profile_id in &profile_ids {
                let Some(entry) = doc.profiles.get_mut(profile_id) else {
                    continue;
                };
                let mut base =
                    serde_json::to_value(&*entry).map_err(|e| Error::msg(e.to_string()))?;
                if let Some(base_map) = base.as_object_mut() {
                    for (k, v) in overlay_map {
                        if !v.is_null() {
                            base_map.insert(k.clone(), v.clone());
                        }
                    }
                }
                *entry = serde_json::from_value(base).map_err(|e| Error::msg(e.to_string()))?;
            }
        }
    }
    let secrets = doc.secrets.clone();
    let registry = awp::Registry::from_document(doc)
        .map_err(|e| Error::msg(format!("invalid registry: {e}")))?;
    let agents: Vec<awp::VirtualAgent> = match selector {
        Selector::Binding(id) => {
            let chain = match cooldowns {
                Some(book) => book.resolve_chain_at(&registry, id, now),
                None => registry.resolve_chain_at(id, now),
            }
            .map_err(|e| Error::msg(format!("resolve {kind} {label}: {e}")))?;
            if chain.is_empty() {
                return Err(Error::msg(format!(
                    "resolve {kind} {label}: no candidate available now"
                )));
            }
            chain
        }
        Selector::Profile(id) => {
            if cooldowns.is_some_and(|book| book.cooling(id, now)) {
                return Err(Error::msg(format!(
                    "resolve {kind} {label}: profile is in refusal cooldown"
                )));
            }
            vec![registry
                .resolve(id)
                .map_err(|e| Error::msg(format!("resolve {kind} {label}: {e}")))?]
        }
    };
    let mut resolved = Vec::with_capacity(agents.len());
    let mut refused = Vec::new();
    for agent in agents {
        let declared_spec =
            serde_json::to_value(agent.spec()).map_err(|e| Error::msg(e.to_string()))?;
        let spec_hash = fnv1a_hex(declared_spec.to_string().as_bytes());
        let profile_id = agent.profile().id.clone();
        let agent = match resolve_program(&agent.profile().agent, agent.profile()) {
            Some(path) => agent.with_program(path.to_string_lossy().into_owned()),
            None => agent,
        };
        let mut lane_errors = Vec::new();
        let Some(admitted) = agent.retain_lanes(|lane_spec| {
            if lane_cannot_register_mcp(lane_spec) {
                lane_errors.push(format!(
                    "{profile_id}: the lane cannot register the session's declared MCP servers"
                ));
                return false;
            }
            match crate::verify::check_spec_for_open(&secrets, &profile_id, lane_spec) {
                Ok(()) => true,
                Err(e) => {
                    lane_errors.push(e.to_string());
                    false
                }
            }
        }) else {
            refused.extend(lane_errors);
            continue;
        };
        let custody = Custody {
            selector: format!("{kind}:{label}"),
            profile: profile_id,
            spec_hash,
            registry_hash: registry_hash.clone(),
            va_version: env!("CARGO_PKG_VERSION"),
        };
        resolved.push(ResolvedCandidate {
            agent: admitted,
            custody,
        });
    }
    if resolved.is_empty() {
        return Err(Error::msg(format!(
            "session/open {kind}:{label}: every candidate refused — {}",
            refused.join("; ")
        )));
    }
    Ok(resolved)
}

/// Resolve the session/open selector against the custody store into its
/// ordered candidate chain. `binding` selectors expand through awp's
/// `resolve_chain` — primary first, then each fallback whose
/// availability covers now; `profile` selectors yield a single
/// candidate. `patch` fields merge into every candidate's profile entry
/// before validation — per-request profile tuning without touching the
/// stored document.
pub fn open_chain(store: &Store, params: &Map<String, Value>) -> Result<Vec<Candidate>> {
    let binding = params.get("binding").and_then(Value::as_str);
    let profile = params.get("profile").and_then(Value::as_str);
    let (selector, label) = match (binding, profile) {
        (Some(b), None) => ("binding", b),
        (None, Some(p)) => ("profile", p),
        _ => {
            return Err(Error::msg(
                "session/open needs exactly one of binding or profile",
            ))
        }
    };
    let (mut doc, registry_hash) = store.load_snapshot()?;
    let profile_ids: Vec<String> = if selector == "binding" {
        let binding = doc
            .bindings
            .get(label)
            .ok_or_else(|| Error::msg(format!("binding not found: {label}")))?;
        // Every candidate in the fallback chain takes the patch — the role
        // stays identically tuned whichever profile actually serves.
        std::iter::once(binding.profile().to_string())
            .chain(binding.fallbacks().iter().map(|f| f.profile().to_string()))
            .collect()
    } else {
        vec![label.to_string()]
    };
    if !doc.profiles.contains_key(&profile_ids[0]) {
        return Err(Error::msg(format!("profile not found: {}", profile_ids[0])));
    }
    if let Some(patch) = params.get("patch").and_then(Value::as_object) {
        for profile_id in &profile_ids {
            let Some(entry) = doc.profiles.get_mut(profile_id) else {
                continue;
            };
            let mut base = serde_json::to_value(&*entry).map_err(|e| Error::msg(e.to_string()))?;
            if let Some(base_map) = base.as_object_mut() {
                for (k, v) in patch {
                    base_map.insert(k.clone(), v.clone());
                }
            }
            *entry = serde_json::from_value(base).map_err(|e| Error::msg(e.to_string()))?;
        }
    }
    let secrets = doc.secrets.clone();
    let registry = awp::Registry::from_document(doc)
        .map_err(|e| Error::msg(format!("invalid registry: {e}")))?;
    let agents: Vec<awp::VirtualAgent> = if selector == "binding" {
        let chain = registry
            .resolve_chain(label)
            .map_err(|e| Error::msg(format!("resolve {selector} {label}: {e}")))?;
        if chain.is_empty() {
            return Err(Error::msg(format!(
                "resolve {selector} {label}: no candidate available now"
            )));
        }
        chain
    } else {
        vec![registry
            .resolve(label)
            .map_err(|e| Error::msg(format!("resolve {selector} {label}: {e}")))?]
    };
    // The primary's declared tuning identifies "restated" request
    // fields: a request value equal to the binding's own declaration
    // carries no new intent — each candidate's own declaration governs
    // that field instead. Genuine request overrides (values differing
    // from the primary's declaration) stay pinned on every candidate,
    // keeping the role identically tuned by explicit request while the
    // backing profile may differ.
    let primary = agents.first().map(|agent| agent.profile().clone());
    // A resumable session is an address ({agent, session}), not a token
    // to broadcast: only candidates owned by the address's agent ever
    // receive it; every other candidate opens fresh.
    let address = session_address(params);
    let mut bare_attached = false;
    let mut chain = Vec::with_capacity(agents.len());
    let mut refused = Vec::new();
    // Lane variants that provably cannot carry this open's declared MCP
    // servers (a cli lane has no registration surface at all). They are
    // held out of the candidate order like failed spawns: attempted
    // mid-chain, a guaranteed refusal would mask the real last failure,
    // and a mid-turn failover could strand on a lane that can never
    // answer. Only when nothing servable survives does the first such
    // candidate stand — a4aa then still answers with the stable typed
    // `agent_mcp_server_invalid` refusal the host expects.
    let mut unservable: Vec<Candidate> = Vec::new();
    for agent in agents {
        // AwP already materialized every declared lane with this profile.
        // Preserve that order before moving to the next profile: dropping
        // alternates here would discard native capabilities (such as ACP
        // MCP registration when the primary SDK has no such surface).
        for lane_spec in agent.lane_specs() {
            // A candidate whose parameters do not verify cannot serve — drop
            // it like a failed spawn and let the next candidate answer. The
            // open itself only fails when nothing survives.
            if let Err(e) =
                crate::verify::check_spec_for_open(&secrets, &agent.profile().id, lane_spec)
            {
                refused.push(e.to_string());
                continue;
            }
            let mut spec =
                serde_json::to_value(lane_spec).map_err(|e| Error::msg(e.to_string()))?;
            // Hash the declared spec, not the materialized one — secret
            // resolution must not change the custody pin when a credential
            // rotates.
            let spec_hash = fnv1a_hex(spec.to_string().as_bytes());
            resolve_spec_env(&mut spec, &secrets);
            let custody = Custody {
                selector: format!("{selector}:{label}"),
                profile: agent.profile().id.clone(),
                spec_hash,
                registry_hash: registry_hash.clone(),
                va_version: env!("CARGO_PKG_VERSION"),
            };
            let mut out = Map::new();
            out.insert("spec".into(), spec);
            for key in ["cwd", "env", "options"] {
                if let Some(v) = params.get(key) {
                    out.insert(key.into(), v.clone());
                }
            }
            // A bare legacy id attaches only to the first servable
            // candidate; an owned address waits for its owner (or never
            // leaves, when the owner is not in this chain).
            let first_servable = !bare_attached && chain.is_empty();
            if let Some(resume) = candidate_resume(&address, &agent.profile().agent, first_servable)
            {
                out.insert("resume".into(), Value::String(resume));
            }
            let session_support = lane_spec.selector_support(a4aa::SelectorPhase::Session);
            match out.get_mut("options") {
                Some(Value::Object(options)) => merge_declared_tuning(
                    options,
                    agent.profile(),
                    primary.as_ref(),
                    &session_support,
                ),
                None => {
                    let mut options = Map::new();
                    merge_declared_tuning(
                        &mut options,
                        agent.profile(),
                        primary.as_ref(),
                        &session_support,
                    );
                    if !options.is_empty() {
                        out.insert("options".into(), Value::Object(options));
                    }
                }
                _ => {}
            }
            let candidate = Candidate {
                agent: agent.profile().agent.clone(),
                params: Value::Object(out),
                custody,
            };
            if lane_cannot_register_mcp(lane_spec) {
                refused.push(format!(
                    "{}: the lane cannot register the session's declared MCP servers",
                    agent.profile().id
                ));
                unservable.push(candidate);
                continue;
            }
            bare_attached |= candidate.params.get("resume").is_some();
            chain.push(candidate);
        }
    }

    if chain.is_empty() {
        // Nothing servable survives: re-admit the first refused candidate
        // so a4aa's own typed refusal, not an untyped resolve error, is
        // what the host sees.
        chain.extend(unservable.into_iter().take(1));
    }
    if chain.is_empty() {
        return Err(Error::msg(format!(
            "session/open {selector}:{label}: every candidate refused — {}",
            refused.join("; ")
        )));
    }
    Ok(chain)
}

/// Whether a materialized lane spec provably cannot register its declared
/// MCP servers. The cli lane has no registration surface — a4aa refuses
/// any non-empty list at open — and an rpc lane needs a declared
/// `mcpConfig` (already refused by `check_spec_for_open`, kept here so the
/// predicate names the full contract). acp and serve carry the list
/// natively.
fn lane_cannot_register_mcp(spec: &a4aa::AgentSpec) -> bool {
    match &spec.lane {
        a4aa::LaneSpec::Cli(cli) => !cli.mcp_servers.is_empty(),
        a4aa::LaneSpec::Rpc(rpc) => !rpc.mcp_servers.is_empty() && rpc.mcp_config.is_none(),
        _ => false,
    }
}

/// The declared value of one tuning field on a profile.
fn declared_field<'a>(profile: &'a awp::Profile, key: &str) -> Option<&'a str> {
    let field = match key {
        "model" => &profile.model,
        "mode" => &profile.mode,
        "effort" => &profile.effort,
        "permission" => &profile.permission,
        _ => return None,
    };
    field.as_deref()
}

/// Merge the candidate profile's declared tuning into session options.
/// Request fields restating the *primary* candidate's declaration drop
/// out — the candidate's own declaration then governs them — while
/// genuine overrides stay pinned and remaining gaps take the declared
/// values. This is what makes a heterogeneous fallback chain viable:
/// each candidate serves with the tuning its profile declares, not the
/// primary's.
///
/// Only selectors the lane consumes at session establishment are
/// forwarded: a declaration a lane has no session surface for (RPC/ACP
/// permission presets, session-phase effort on lanes that apply it per
/// turn) stays admission metadata rather than becoming a session option
/// the lane must refuse.
fn merge_declared_tuning(
    options: &mut Map<String, Value>,
    profile: &awp::Profile,
    primary: Option<&awp::Profile>,
    support: &a4aa::SelectorSupportSet,
) {
    for key in ["model", "mode", "effort", "permission"] {
        let supported = match key {
            "model" => support.model,
            "mode" => support.mode,
            "effort" => support.effort,
            "permission" => support.permission,
            _ => a4aa::SelectorSupport::Unsupported,
        };
        if supported == a4aa::SelectorSupport::Unsupported {
            continue;
        }
        let restated = options
            .get(key)
            .and_then(Value::as_str)
            .zip(primary.and_then(|p| declared_field(p, key)))
            .is_some_and(|(requested, declared)| requested == declared);
        if restated {
            options.remove(key);
        }
        if !options.contains_key(key) {
            if let Some(declared) = declared_field(profile, key) {
                options.insert(key.to_string(), Value::String(declared.to_string()));
            }
        }
    }
}

/// Resolve the session/open selector to the first available candidate —
/// the spec a4aa opens when no failover is needed.
pub fn open_params(store: &Store, params: &Map<String, Value>) -> Result<(Value, Custody)> {
    let first = open_chain(store, params)?
        .into_iter()
        .next()
        .expect("open_chain never resolves empty");
    Ok((first.params, first.custody))
}

fn resolve_spec_env(
    spec: &mut Value,
    secrets: &std::collections::BTreeMap<String, Vec<awp::SecretRecipe>>,
) {
    let auth_key_name = spec
        .pointer("/authKey/hostEnv/host_env")
        .or_else(|| spec.pointer("/auth_key/hostEnv/host_env"))
        .and_then(Value::as_str)
        .map(str::to_owned);

    for ptr in ["/command/env/inheritAll/set", "/command/env/sanitized/set"] {
        if let Some(set) = spec.pointer_mut(ptr).and_then(Value::as_object_mut) {
            let mut to_remove = Vec::new();
            for (k, value) in set.iter_mut() {
                let resolved =
                    if let Some(name) = value.pointer("/secret/secret").and_then(Value::as_str) {
                        secrets.get(name).and_then(|r| awp::resolve_secret(r))
                    } else if let Some(name) =
                        value.pointer("/hostEnv/host_env").and_then(Value::as_str)
                    {
                        std::env::var(name).ok().filter(|v| !v.is_empty())
                    } else {
                        None
                    };
                if let Some(resolved) = resolved {
                    *value = Value::String(resolved);
                } else if value.is_object() {
                    // Drop unresolved HostEnv/Secret references so sidecar wire validation doesn't reject the spec.
                    to_remove.push(k.clone());
                }
            }
            for k in to_remove {
                set.remove(&k);
            }

            // If auth_key names a hostEnv, ensure its value is resolved into set
            if let Some(name) = auth_key_name.as_deref() {
                if !set.contains_key(name) {
                    let resolved = secrets
                        .get(name)
                        .and_then(|r| awp::resolve_secret(r))
                        .or_else(|| std::env::var(name).ok().filter(|v| !v.is_empty()));
                    if let Some(val) = resolved {
                        set.insert(name.to_owned(), Value::String(val));
                    }
                }
            }
        }
    }
}

impl std::fmt::Debug for Candidate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Candidate")
            .field("agent", &self.agent)
            .field("params", &"<redacted>")
            .field("custody", &self.custody)
            .finish()
    }
}

fn session_key(id: &str) -> Option<String> {
    (!id.is_empty()).then(|| id.to_owned())
}

/// Bounded relay channel capacity so a stalled consumer applies backpressure
/// rather than buffering unbounded frames in memory.
const EVENT_QUEUE_CAP: usize = 256;

/// Retired relabel entries stay only long enough for in-flight events from a
/// closing session to drain.
const RETIRED_CAP: usize = 64;

enum RelayEvent {
    HostLine(String),
    HostReadError(io::Error),
    HostClosed,
    DownstreamLine(String),
    DownstreamReadError(io::Error),
    DownstreamClosed,
}

enum ControlFlow {
    Continue,
    HostWriteFailed(io::Error),
    DownstreamLost(Option<io::Error>),
}

/// One in-flight `session/open` shepherded through the candidate chain.
struct PendingOpen {
    host_id: Value,
    current: Candidate,
    rest: VecDeque<Candidate>,
    attempts: u32,
    hops: Vec<Value>,
    fresh: bool,
    replay_uncertain: bool,
}

/// A live session's remaining fallback lane.
struct LiveSession {
    custody: Custody,
    agent: String,
    native_session: String,
    rest: VecDeque<Candidate>,
    host_session: String,
    replay_uncertain: bool,
}

/// One reopen attempt for a live session after a retryable turn failure.
struct PendingReopen {
    host_session: String,
    superseded: String,
    superseded_agent: String,
    superseded_native: String,
    current: Candidate,
    rest: VecDeque<Candidate>,
    prompt: Value,
    prompt_id: Value,
    last_failure: Value,
    attempts: u32,
    hops: Vec<Value>,
    fresh: bool,
    sent_resume: bool,
    replay_uncertain: bool,
}

struct InFlightPrompt {
    session_id: String,
    host_id: Value,
    body: Value,
    cancelled: bool,
}

fn write_line(writer: &mut impl io::Write, line: &Value) -> io::Result<()> {
    writeln!(writer, "{line}")?;
    writer.flush()
}

fn write_downstream(
    child_in: &mut Option<std::process::ChildStdin>,
    line: &Value,
) -> io::Result<()> {
    let Some(writer) = child_in.as_mut() else {
        return Err(io::Error::new(
            io::ErrorKind::BrokenPipe,
            "downstream stdin closed",
        ));
    };
    write_line(writer, line)
}

/// Produce a bounded, payload-free description of a JSON parse failure so
/// diagnostics never leak raw input or secrets.
fn json_parse_error_detail(err: &serde_json::Error) -> String {
    let category = match err.classify() {
        serde_json::error::Category::Syntax => "syntax error",
        serde_json::error::Category::Data => "invalid data",
        serde_json::error::Category::Eof => "unexpected end of input",
        serde_json::error::Category::Io => "io error",
    };
    let column = err.column();
    if column > 0 {
        format!("{category} at column {column}")
    } else {
        category.to_owned()
    }
}

#[must_use]
fn parse_error_reply(err: &serde_json::Error) -> Value {
    serde_json::json!({
        "jsonrpc": "2.0",
        "id": Value::Null,
        "error": {
            "code": -32700,
            "message": "Invalid JSON request.",
            "data": {
                "stage": "parse",
                "detail": json_parse_error_detail(err),
            },
        },
    })
}
fn log_stderr(msg: impl std::fmt::Display) {
    let mut err = io::stderr().lock();
    let _stderr_closed = writeln!(err, "{msg}").is_err();
}

/// Single-owner relay routing state.
struct RelayState {
    pending: HashMap<Value, PendingOpen>,
    sessions: HashMap<String, LiveSession>,
    aliases: HashMap<String, String>,
    in_flight: HashMap<Value, InFlightPrompt>,
    reopens: HashMap<Value, PendingReopen>,
    retired: VecDeque<(String, String)>,
    internal_calls: HashSet<Value>,
    cancelled_reopens: HashSet<Value>,
    pending_downstream_err: Option<io::Error>,
    next_id: u64,
    pid: u32,
}

impl RelayState {
    fn new() -> Self {
        Self {
            pending: HashMap::new(),
            sessions: HashMap::new(),
            aliases: HashMap::new(),
            in_flight: HashMap::new(),
            reopens: HashMap::new(),
            retired: VecDeque::new(),
            internal_calls: HashSet::new(),
            cancelled_reopens: HashSet::new(),
            pending_downstream_err: None,
            next_id: 0,
            pid: std::process::id(),
        }
    }

    fn take_downstream_err(&mut self) -> Option<io::Error> {
        self.pending_downstream_err.take()
    }

    fn mint_id(&mut self, prefix: &str) -> Value {
        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1);
        Value::String(format!("{prefix}-{}-{id}", self.pid))
    }

    fn retire(&mut self, downstream: String, host: String) {
        if let Some(pos) = self
            .retired
            .iter()
            .position(|(down, _)| down == &downstream)
        {
            self.retired.remove(pos);
        }
        self.retired.push_back((downstream, host));
        while self.retired.len() > RETIRED_CAP {
            self.retired.pop_front();
        }
    }

    fn install_live_session(&mut self, downstream: String, live: LiveSession) {
        self.aliases
            .insert(live.host_session.clone(), downstream.clone());
        if live.native_session != downstream.as_str() {
            if let Some(native_alias) = session_key(&live.native_session) {
                self.aliases.insert(native_alias, downstream.clone());
            }
        }
        self.sessions.insert(downstream, live);
    }

    fn resolve_event_host_session(&self, sid: &String) -> Option<&String> {
        self.sessions
            .get(sid)
            .map(|live| &live.host_session)
            .or_else(|| {
                self.retired
                    .iter()
                    .find(|(down, _)| down == sid)
                    .map(|(_, host)| host)
            })
    }

    fn invalidate_reopens_for(
        &mut self,
        target_session: Option<&String>,
        target_alias: Option<&String>,
        reason: &str,
        stdout: &mut impl Write,
    ) -> ControlFlow {
        let matching: Vec<Value> = self
            .reopens
            .iter()
            .filter(|(_, r)| {
                target_session.is_some_and(|s| &r.superseded == s)
                    || target_alias.is_some_and(|a| &r.host_session == a)
            })
            .map(|(id, _)| id.clone())
            .collect();
        for key in matching {
            if let Some(reopen) = self.reopens.remove(&key) {
                if reason == "cancelled" {
                    if let Some(live) = self.sessions.get_mut(&reopen.superseded) {
                        let mut restored = VecDeque::with_capacity(1 + reopen.rest.len());
                        restored.push_back(reopen.current);
                        restored.extend(reopen.rest);
                        restored.extend(std::mem::take(&mut live.rest));
                        live.rest = restored;
                    }
                }
                self.cancelled_reopens.insert(key);
                let cancelled = serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": reopen.prompt_id,
                    "error": {
                        "code": -32001,
                        "message": format!("session/prompt aborted: {reason}"),
                        "data": { "stage": "session/prompt", "code": reason }
                    },
                });
                if let Err(err) = write_line(stdout, &cancelled) {
                    return ControlFlow::HostWriteFailed(err);
                }
            }
        }
        ControlFlow::Continue
    }

    fn handle_host_line(
        &mut self,
        store: &Store,
        line: &str,
        child_in: &mut Option<ChildStdin>,
        stdout: &mut impl Write,
    ) -> ControlFlow {
        if line.trim().is_empty() {
            return ControlFlow::Continue;
        }
        let mut message: Value = match serde_json::from_str(line) {
            Ok(v) => v,
            Err(e) => {
                let reply = parse_error_reply(&e);
                return match write_line(stdout, &reply) {
                    Ok(()) => ControlFlow::Continue,
                    Err(err) => ControlFlow::HostWriteFailed(err),
                };
            }
        };

        let is_open = message.get("method").and_then(Value::as_str) == Some("session/open");
        if is_open {
            if let Some(reply) = self.prepare_open_request(store, &mut message) {
                return match write_line(stdout, &reply) {
                    Ok(()) => ControlFlow::Continue,
                    Err(err) => ControlFlow::HostWriteFailed(err),
                };
            }
        }
        if let ControlFlow::HostWriteFailed(err) =
            self.track_host_session_request(&mut message, stdout)
        {
            return ControlFlow::HostWriteFailed(err);
        }

        match write_downstream(child_in, &message) {
            Ok(()) => ControlFlow::Continue,
            Err(err) => {
                log_stderr(format!("va serve: downstream write failed: {err}"));
                ControlFlow::DownstreamLost(Some(err))
            }
        }
    }

    fn prepare_open_request(&mut self, store: &Store, message: &mut Value) -> Option<Value> {
        let id = message.get("id").cloned();
        let params_val = message.get("params").cloned().unwrap_or(Value::Null);
        let empty = Map::new();
        let params_obj = params_val.as_object().unwrap_or(&empty);
        let chain = match open_chain(store, params_obj) {
            Ok(chain) => chain,
            Err(e) => {
                return Some(serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": id.unwrap_or(Value::Null),
                    "error": {
                        "code": -32602,
                        "message": e.to_string(),
                        "data": { "stage": "resolve" }
                    },
                }));
            }
        };
        let mut rest: VecDeque<Candidate> = chain.into();
        let Some(first) = rest.pop_front() else {
            return Some(serde_json::json!({
                "jsonrpc": "2.0",
                "id": id.unwrap_or(Value::Null),
                "error": {
                    "code": -32602,
                    "message": "session/open resolved no candidates",
                    "data": { "stage": "resolve" }
                },
            }));
        };
        if let Some(obj) = message.as_object_mut() {
            obj.insert("params".into(), first.params.clone());
            if let Some(host_id) = id {
                let internal = self.mint_id("va-open");
                let replay_uncertain = params_obj
                    .get("replayUncertain")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                obj.insert("id".into(), internal.clone());
                self.pending.insert(
                    internal,
                    PendingOpen {
                        host_id,
                        current: first,
                        rest,
                        attempts: 1,
                        hops: Vec::new(),
                        fresh: false,
                        replay_uncertain,
                    },
                );
            }
        }
        None
    }

    fn track_host_session_request(
        &mut self,
        message: &mut Value,
        stdout: &mut impl Write,
    ) -> ControlFlow {
        let Some(method) = message
            .get("method")
            .and_then(Value::as_str)
            .filter(|m| m.starts_with("session/"))
            .map(str::to_owned)
        else {
            return ControlFlow::Continue;
        };
        let host_alias = message
            .get("params")
            .and_then(|p| p.get("sessionId"))
            .and_then(Value::as_str)
            .and_then(session_key);
        let mapped_sid = host_alias
            .as_ref()
            .and_then(|alias| self.aliases.get(alias).cloned());
        if let (Some(alias), Some(current)) = (&host_alias, &mapped_sid) {
            if current.as_str() != alias.as_str() {
                if let Some(params) = message.get_mut("params").and_then(Value::as_object_mut) {
                    params.insert(
                        "sessionId".into(),
                        Value::String(current.as_str().to_owned()),
                    );
                }
            }
        }
        let effective_sid = mapped_sid.or_else(|| {
            message
                .get("params")
                .and_then(|p| p.get("sessionId"))
                .and_then(Value::as_str)
                .and_then(session_key)
        });
        if method == "session/prompt" {
            if let (Some(id), Some(sid)) = (message.get("id").cloned(), effective_sid) {
                self.in_flight.insert(
                    id.clone(),
                    InFlightPrompt {
                        session_id: sid,
                        host_id: id,
                        body: message.clone(),
                        cancelled: false,
                    },
                );
            }
            return ControlFlow::Continue;
        }
        if method == "session/cancel" {
            // Cancel aborts in-flight turn/failover reopen while leaving the
            // session itself open, matching `a4aa` cancel vs close semantics.
            for prompt in self.in_flight.values_mut() {
                if effective_sid
                    .as_ref()
                    .is_some_and(|s| &prompt.session_id == s)
                    || host_alias.as_ref().is_some_and(|a| {
                        self.sessions
                            .get(&prompt.session_id)
                            .is_some_and(|live| &live.host_session == a)
                    })
                {
                    prompt.cancelled = true;
                }
            }
            return self.invalidate_reopens_for(
                effective_sid.as_ref(),
                host_alias.as_ref(),
                "cancelled",
                stdout,
            );
        }
        if matches!(method.as_str(), "session/close" | "session/delete") {
            let flow = self.invalidate_reopens_for(
                effective_sid.as_ref(),
                host_alias.as_ref(),
                "session_closed",
                stdout,
            );
            if let Some(sid) = &effective_sid {
                self.sessions.remove(sid);
                self.aliases
                    .retain(|host, down| host.as_str() != sid.as_str() && down != sid);
            }
            if let Some(alias) = &host_alias {
                self.retired.retain(|(down, host)| {
                    host != alias && effective_sid.as_ref().is_none_or(|sid| down != sid)
                });
            }
            return flow;
        }
        ControlFlow::Continue
    }

    fn handle_cancelled_reopen_reply(
        &mut self,
        message: &Value,
        child_in: &mut Option<ChildStdin>,
    ) {
        let Some(late_sid) = message
            .get("result")
            .and_then(|r| r.get("sessionId"))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        else {
            return;
        };
        let close_id = self.mint_id("va-close");
        let close_msg = serde_json::json!({
            "jsonrpc": "2.0",
            "id": close_id,
            "method": "session/close",
            "params": { "sessionId": late_sid },
        });
        match write_downstream(child_in, &close_msg) {
            Ok(()) => {
                self.internal_calls.insert(close_id);
            }
            Err(err) => {
                log_stderr(format!(
                    "va serve: failed closing late cancelled reopen session: {err}"
                ));
                self.pending_downstream_err = Some(err);
            }
        }
    }

    fn handle_downstream_line(
        &mut self,
        line: &str,
        child_in: &mut Option<ChildStdin>,
        stdout: &mut impl Write,
    ) -> ControlFlow {
        if line.trim().is_empty() {
            return ControlFlow::Continue;
        }
        let mut message: Value = match serde_json::from_str(line) {
            Ok(v) => v,
            Err(e) => {
                log_stderr(format!(
                    "va serve: dropped non-JSON downstream line ({} bytes: {})",
                    line.len(),
                    json_parse_error_detail(&e)
                ));
                return ControlFlow::Continue;
            }
        };

        if message.get("method").is_none() {
            if let Some(id) = message.get("id") {
                let key = id.clone();
                if self.internal_calls.remove(&key) {
                    return ControlFlow::Continue;
                }
                if self.cancelled_reopens.remove(&key) {
                    self.handle_cancelled_reopen_reply(&message, child_in);
                    return ControlFlow::Continue;
                }
                if let Some(reopen) = self.reopens.remove(&key) {
                    let Some(out) = self.handle_reopen_reply(reopen, message, child_in) else {
                        return ControlFlow::Continue;
                    };
                    return match write_line(stdout, &out) {
                        Ok(()) => ControlFlow::Continue,
                        Err(err) => ControlFlow::HostWriteFailed(err),
                    };
                }
                if let Some(open) = self.pending.remove(&key) {
                    let Some(out) = self.handle_open_reply(open, message, child_in) else {
                        return ControlFlow::Continue;
                    };
                    return match write_line(stdout, &out) {
                        Ok(()) => ControlFlow::Continue,
                        Err(err) => ControlFlow::HostWriteFailed(err),
                    };
                }
                if let Some(prompt) = self.in_flight.remove(&key) {
                    let Some(out) = self.handle_prompt_reply(prompt, message, child_in) else {
                        return ControlFlow::Continue;
                    };
                    return match write_line(stdout, &out) {
                        Ok(()) => ControlFlow::Continue,
                        Err(err) => ControlFlow::HostWriteFailed(err),
                    };
                }
            }
        } else if matches!(
            message.get("method").and_then(Value::as_str),
            Some("session/event" | "permission/request")
        ) {
            if let Some(sid) = message
                .get("params")
                .and_then(|p| p.get("sessionId"))
                .and_then(Value::as_str)
                .and_then(session_key)
            {
                if let Some(host_id) = self.resolve_event_host_session(&sid) {
                    if host_id.as_str() != sid.as_str() {
                        let rewritten = Value::String(host_id.as_str().to_owned());
                        if let Some(params) =
                            message.get_mut("params").and_then(Value::as_object_mut)
                        {
                            params.insert("sessionId".into(), rewritten);
                        }
                    }
                }
            }
        }

        match write_line(stdout, &message) {
            Ok(()) => ControlFlow::Continue,
            Err(err) => ControlFlow::HostWriteFailed(err),
        }
    }
}

/// Spawn `a4aa serve` and run the relay until host stdin closes.
///
/// # Errors
/// Returns an error if the adapter binary cannot be spawned or its stdio
/// pipes are unavailable.
pub fn run(store: &Store) -> Result<()> {
    run_with_runtime(store, Runtime::default())
}

/// Spawn `a4aa serve` using host-supplied [`Runtime`] settings and run the
/// single-owner relay loop until shutdown.
///
/// # Errors
/// Returns [`Error::msg("adapter program must not be empty")`] if the program path is empty,
/// [`Error::SpawnAdapter`] if spawning fails, or [`Error::IoContext`] on
/// transport read/write errors.
pub fn run_with_runtime(store: &Store, runtime: Runtime) -> Result<()> {
    let program = runtime
        .adapter_program
        .or_else(|| std::env::var_os("A4AA_BIN").map(Into::into))
        .unwrap_or_else(|| "a4aa".into());
    if program.as_os_str().is_empty() {
        return Err(Error::msg("adapter program must not be empty"));
    }
    let mut command = Command::new(program);
    command.arg("serve").arg("--trust-host-env");
    command.env("VA_CUSTODY_TREE", "1");
    let mut child: Child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .map_err(crate::io_error)?;
    let mut child_in = child.stdin.take();
    let Some(child_out) = child.stdout.take() else {
        return Err(Error::msg("missing downstream pipe"));
    };

    let (tx, rx) = mpsc::sync_channel(EVENT_QUEUE_CAP);
    spawn_host_reader(tx.clone());
    let upstream = spawn_downstream_reader(child_out, tx);
    let exit_err = run_relay_loop(store, &rx, &mut child_in);

    // Drop the receiver before joining the downstream reader thread so a
    // writer blocked on a full bounded channel unblocks cleanly on shutdown.
    drop(rx);
    drop(child_in.take());
    if exit_err.is_some()
        && child.try_wait().map_err(crate::io_error)?.is_none()
        && child.kill().is_err()
    {
        log_stderr("va: adapter termination failed");
    }
    child.wait().map_err(crate::io_error)?;
    if upstream.join().is_err() {
        return Err(Error::msg("downstream reader panicked"));
    }
    match exit_err {
        Some(err) => Err(err),
        None => Ok(()),
    }
}

fn spawn_host_reader(host_tx: mpsc::SyncSender<RelayEvent>) {
    std::thread::spawn(move || {
        let stdin = io::stdin();
        for line in stdin.lock().lines() {
            match line {
                Ok(text) => {
                    if host_tx.send(RelayEvent::HostLine(text)).is_err() {
                        return;
                    }
                }
                Err(err) => {
                    let _relay_closed = host_tx.send(RelayEvent::HostReadError(err)).is_err();
                    return;
                }
            }
        }
        // Receiver already exited means the relay loop is shutting down.
        let _relay_closed = host_tx.send(RelayEvent::HostClosed).is_err();
    });
}

fn spawn_downstream_reader(
    child_out: std::process::ChildStdout,
    tx: mpsc::SyncSender<RelayEvent>,
) -> std::thread::JoinHandle<()> {
    std::thread::spawn(move || {
        for line in BufReader::new(child_out).lines() {
            match line {
                Ok(text) => {
                    if tx.send(RelayEvent::DownstreamLine(text)).is_err() {
                        return;
                    }
                }
                Err(err) => {
                    let _relay_closed = tx.send(RelayEvent::DownstreamReadError(err)).is_err();
                    return;
                }
            }
        }
        // Receiver already exited means the relay loop is shutting down.
        let _relay_closed = tx.send(RelayEvent::DownstreamClosed).is_err();
    })
}

fn run_relay_loop(
    store: &Store,
    rx: &mpsc::Receiver<RelayEvent>,
    child_in: &mut Option<ChildStdin>,
) -> Option<Error> {
    let mut state = RelayState::new();
    let stdout_handle = io::stdout();
    let mut stdout = stdout_handle.lock();
    let mut exit_err: Option<Error> = None;

    while let Ok(event) = rx.recv() {
        let flow = match event {
            RelayEvent::HostLine(line) => {
                state.handle_host_line(store, &line, child_in, &mut stdout)
            }
            RelayEvent::HostReadError(err) => {
                log_stderr(format!("va serve: host stdin read failed: {err}"));
                drop(child_in.take());
                exit_err = Some(Error(format!("host stdin read failed: {}", err.kind())));
                ControlFlow::Continue
            }
            RelayEvent::HostClosed => {
                drop(child_in.take());
                ControlFlow::Continue
            }
            RelayEvent::DownstreamLine(line) => {
                state.handle_downstream_line(&line, child_in, &mut stdout)
            }
            RelayEvent::DownstreamReadError(err) => {
                log_stderr(format!("va serve: downstream stdout read failed: {err}"));
                exit_err = Some(Error(format!(
                    "downstream stdout read failed: {}",
                    err.kind()
                )));
                ControlFlow::DownstreamLost(None)
            }
            RelayEvent::DownstreamClosed => ControlFlow::DownstreamLost(None),
        };
        match flow {
            ControlFlow::Continue => {
                if let Some(err) = state.take_downstream_err() {
                    if exit_err.is_none() {
                        exit_err = Some(Error(format!(
                            "downstream transport write failed: {}",
                            err.kind()
                        )));
                    }
                    state.drain_lost_transport(&mut stdout);
                    break;
                }
            }
            ControlFlow::HostWriteFailed(err) => {
                exit_err = Some(Error(format!("host stdout write failed: {}", err.kind())));
                break;
            }
            ControlFlow::DownstreamLost(io_err) => {
                if let Some(err) = io_err {
                    if exit_err.is_none() {
                        exit_err = Some(Error(format!(
                            "downstream transport write failed: {}",
                            err.kind()
                        )));
                    }
                }
                state.drain_lost_transport(&mut stdout);
                break;
            }
        }
    }
    exit_err
}

impl RelayState {
    fn close_superseded_session(&mut self, superseded: &str, child_in: &mut Option<ChildStdin>) {
        let close_id = self.mint_id("va-close");
        let close_msg = serde_json::json!({
            "jsonrpc": "2.0",
            "id": close_id,
            "method": "session/close",
            "params": { "sessionId": superseded },
        });
        match write_downstream(child_in, &close_msg) {
            Ok(()) => {
                self.internal_calls.insert(close_id);
            }
            Err(err) => {
                log_stderr(format!(
                    "va serve: failed closing superseded session {}: {err}",
                    superseded
                ));
            }
        }
    }

    fn handle_reopen_reply(
        &mut self,
        reopen: PendingReopen,
        mut message: Value,
        child_in: &mut Option<ChildStdin>,
    ) -> Option<Value> {
        if message.get("error").is_some() || message.get("result").is_none() {
            return self.handle_reopen_failure(reopen, message, child_in);
        }

        let new_session_raw = message
            .get("result")
            .and_then(|r| r.get("sessionId"))
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        let Some(new_session) = session_key(&new_session_raw) else {
            return self.handle_reopen_failure(reopen, message, child_in);
        };
        let new_native = message
            .get("result")
            .and_then(|r| r.get("nativeSessionId"))
            .and_then(Value::as_str)
            .filter(|id| !id.is_empty())
            .unwrap_or(&new_session_raw)
            .to_owned();
        let superseded = reopen.superseded;
        let host_session = reopen.host_session.clone();

        self.install_live_session(
            new_session.clone(),
            LiveSession {
                custody: reopen.current.custody,
                agent: reopen.current.agent.clone(),
                native_session: new_native.clone(),
                rest: reopen.rest,
                host_session: host_session.clone(),
                replay_uncertain: reopen.replay_uncertain,
            },
        );
        if let Some(result) = message.get_mut("result").and_then(Value::as_object_mut) {
            result.insert(
                "sessionAddress".into(),
                serde_json::json!({
                    "agent": reopen.current.agent,
                    "session": new_native,
                }),
            );
        }

        self.sessions.remove(&superseded);
        self.retire(superseded.clone(), host_session);
        self.close_superseded_session(&superseded, child_in);

        let internal = self.mint_id("va-open");
        let mut replay = reopen.prompt;
        if let Some(params) = replay.get_mut("params").and_then(Value::as_object_mut) {
            params.insert("sessionId".into(), Value::String(new_session_raw));
        }
        let mut stored = replay.clone();
        if let Some(obj) = stored.as_object_mut() {
            obj.insert("id".into(), reopen.prompt_id.clone());
        }
        if let Some(obj) = replay.as_object_mut() {
            obj.insert("id".into(), internal.clone());
        }
        self.in_flight.insert(
            internal.clone(),
            InFlightPrompt {
                session_id: new_session,
                host_id: reopen.prompt_id.clone(),
                body: stored,
                cancelled: false,
            },
        );
        if let Err(err) = write_downstream(child_in, &replay) {
            self.in_flight.remove(&internal);
            log_stderr(format!(
                "va serve: failed replaying prompt after reopen: {err}"
            ));
            self.pending_downstream_err = Some(err);
            return Some(serde_json::json!({
                "jsonrpc": "2.0",
                "id": reopen.prompt_id,
                "error": {
                    "code": -32603,
                    "message": "agent_protocol_failed [session/open]: downstream transport lost",
                    "data": { "stage": "session/open", "code": "transport_error" }
                },
            }));
        }
        None
    }

    fn handle_reopen_failure(
        &mut self,
        mut reopen: PendingReopen,
        mut message: Value,
        child_in: &mut Option<ChildStdin>,
    ) -> Option<Value> {
        let err_val = message.get("error").unwrap_or(&Value::Null);
        reopen
            .hops
            .push(hop_record(&reopen.current.custody, err_val));
        if !reopen.fresh && reopen.sent_resume && stale_session_refusal(err_val) {
            let internal = self.mint_id("va-open");
            let retry = serde_json::json!({
                "jsonrpc": "2.0",
                "id": internal,
                "method": "session/open",
                "params": params_without_resume(&reopen.current.params),
            });
            match write_downstream(child_in, &retry) {
                Ok(()) => {
                    reopen.fresh = true;
                    reopen.sent_resume = false;
                    self.reopens.insert(internal, reopen);
                    return None;
                }
                Err(err) => {
                    log_stderr(format!(
                        "va serve: failed writing fresh reopen retry: {err}"
                    ));
                    self.pending_downstream_err = Some(err);
                }
            }
        }
        if let Some(next) = reopen.rest.pop_front() {
            let internal = self.mint_id("va-open");
            let retry_params =
                failover_params(&next, &reopen.superseded_agent, &reopen.superseded_native);
            let sent_resume = retry_params.get("resume").is_some();
            let retry = serde_json::json!({
                "jsonrpc": "2.0",
                "id": internal,
                "method": "session/open",
                "params": retry_params,
            });
            match write_downstream(child_in, &retry) {
                Ok(()) => {
                    self.reopens.insert(
                        internal,
                        PendingReopen {
                            current: next,
                            attempts: reopen.attempts + 1,
                            fresh: false,
                            sent_resume,
                            ..reopen
                        },
                    );
                    return None;
                }
                Err(err) => {
                    log_stderr(format!("va serve: failed writing next reopen hop: {err}"));
                    self.pending_downstream_err = Some(err);
                }
            }
        }
        if let Some(obj) = message.as_object_mut() {
            obj.remove("result");
            if reopen.last_failure.is_object() {
                obj.insert("error".into(), reopen.last_failure);
            } else if obj.get("error").is_none_or(|e| !e.is_object()) {
                obj.insert(
                    "error".into(),
                    serde_json::json!({
                        "code": -32603,
                        "message": "agent_protocol_failed [session/open]: missing sessionId",
                        "data": { "stage": "session/open", "code": "missing_session_id" }
                    }),
                );
            }
            if let Some(error) = obj.get_mut("error").filter(|e| e.is_object()) {
                annotate_chain_failure(error, reopen.attempts, &reopen.hops);
            }
            obj.insert("id".into(), reopen.prompt_id);
        }
        Some(message)
    }

    fn record_open_result(&mut self, open: &mut PendingOpen, message: &mut Value) {
        let Some(result) = message.get_mut("result").and_then(Value::as_object_mut) else {
            return;
        };
        if let Some(raw_session_id) = result.get("sessionId").and_then(Value::as_str) {
            if let (Some(session_id), Some(host_session)) =
                (session_key(raw_session_id), session_key(raw_session_id))
            {
                let native = result
                    .get("nativeSessionId")
                    .and_then(Value::as_str)
                    .filter(|id| !id.is_empty())
                    .unwrap_or(raw_session_id)
                    .to_owned();
                self.install_live_session(
                    session_id,
                    LiveSession {
                        custody: open.current.custody.clone(),
                        agent: open.current.agent.clone(),
                        native_session: native.clone(),
                        rest: std::mem::take(&mut open.rest),
                        host_session,
                        replay_uncertain: open.replay_uncertain,
                    },
                );
                result.insert(
                    "sessionAddress".into(),
                    serde_json::json!({
                        "agent": open.current.agent,
                        "session": native,
                    }),
                );
            }
        }
        result.insert(
            "custody".into(),
            serde_json::to_value(&open.current.custody).unwrap_or(Value::Null),
        );
    }

    fn handle_open_reply(
        &mut self,
        mut open: PendingOpen,
        mut message: Value,
        child_in: &mut Option<ChildStdin>,
    ) -> Option<Value> {
        let has_valid_session = message.get("error").is_none()
            && message
                .get("result")
                .and_then(|r| r.get("sessionId"))
                .and_then(Value::as_str)
                .and_then(session_key)
                .is_some();
        if has_valid_session {
            self.record_open_result(&mut open, &mut message);
        } else {
            if let Some(obj) = message.as_object_mut() {
                obj.remove("result");
                if obj.get("error").is_none_or(|e| !e.is_object()) {
                    obj.insert(
                        "error".into(),
                        serde_json::json!({
                            "code": -32603,
                            "message": "agent_protocol_failed [session/open]: missing sessionId",
                            "data": { "stage": "session/open", "code": "missing_session_id" }
                        }),
                    );
                }
            }
            let err_val = message.get("error").unwrap_or(&Value::Null);
            open.hops.push(hop_record(&open.current.custody, err_val));
            if !open.fresh
                && open.current.params.get("resume").is_some()
                && stale_session_refusal(err_val)
            {
                let internal = self.mint_id("va-open");
                let retry = serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": internal,
                    "method": "session/open",
                    "params": params_without_resume(&open.current.params),
                });
                match write_downstream(child_in, &retry) {
                    Ok(()) => {
                        open.fresh = true;
                        self.pending.insert(internal, open);
                        return None;
                    }
                    Err(err) => {
                        log_stderr(format!("va serve: failed writing fresh open retry: {err}"));
                        self.pending_downstream_err = Some(err);
                    }
                }
            }
            if let Some(next) = open.rest.pop_front() {
                let internal = self.mint_id("va-open");
                let retry = serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": internal,
                    "method": "session/open",
                    "params": next.params,
                });
                match write_downstream(child_in, &retry) {
                    Ok(()) => {
                        self.pending.insert(
                            internal,
                            PendingOpen {
                                host_id: open.host_id,
                                current: next,
                                rest: open.rest,
                                attempts: open.attempts + 1,
                                hops: open.hops,
                                fresh: false,
                                replay_uncertain: open.replay_uncertain,
                            },
                        );
                        return None;
                    }
                    Err(err) => {
                        log_stderr(format!("va serve: failed writing next open hop: {err}"));
                        self.pending_downstream_err = Some(err);
                    }
                }
            }
            if open.attempts > 1 {
                if let Some(error) = message.get_mut("error").filter(|e| e.is_object()) {
                    annotate_chain_failure(error, open.attempts, &open.hops);
                }
            }
        }
        if let Some(obj) = message.as_object_mut() {
            obj.insert("id".into(), open.host_id);
        }
        Some(message)
    }

    fn stamp_prompt_reply(&self, session_id: &String, host_id: Value, message: &mut Value) {
        if let Some(obj) = message.as_object_mut() {
            obj.insert("id".into(), host_id);
            if let Some(result) = obj.get_mut("result").and_then(Value::as_object_mut) {
                if let Some(live) = self.sessions.get(session_id) {
                    result.insert(
                        "sessionAddress".into(),
                        serde_json::json!({
                            "agent": live.agent,
                            "session": live.native_session,
                        }),
                    );
                    result.insert(
                        "custody".into(),
                        serde_json::to_value(&live.custody).unwrap_or(Value::Null),
                    );
                }
            }
        }
    }

    fn normalize_contradictory_prompt_reply(message: &mut Value) -> bool {
        if message.get("result").is_none() || message.get("error").is_none() {
            return false;
        }
        if let Some(obj) = message.as_object_mut() {
            obj.remove("result");
            if obj.get("error").is_none_or(|e| !e.is_object()) {
                obj.insert(
                    "error".into(),
                    serde_json::json!({
                        "code": -32603,
                        "message": "agent_protocol_failed [session/prompt]: contradictory response with both result and error",
                        "data": { "stage": "session/prompt", "code": "contradictory_response", "uncertainEffect": true }
                    }),
                );
            }
        }
        true
    }

    fn handle_prompt_reply(
        &mut self,
        prompt: InFlightPrompt,
        mut message: Value,
        child_in: &mut Option<ChildStdin>,
    ) -> Option<Value> {
        if Self::normalize_contradictory_prompt_reply(&mut message) {
            self.stamp_prompt_reply(&prompt.session_id, prompt.host_id, &mut message);
            return Some(message);
        }
        let error_data = message.get("error").and_then(|e| e.get("data"));
        let is_retryable_flag = error_data
            .and_then(|d| d.get("retryable"))
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let is_uncertain = error_data
            .and_then(|d| d.get("uncertainEffect"))
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let replay_allowed = !is_uncertain
            || self
                .sessions
                .get(&prompt.session_id)
                .is_some_and(|live| live.replay_uncertain);
        let retryable = !prompt.cancelled && is_retryable_flag && replay_allowed;

        let next_lane = if retryable {
            self.sessions.get_mut(&prompt.session_id).and_then(|live| {
                live.rest.pop_front().map(|next| {
                    let remaining = std::mem::take(&mut live.rest);
                    (
                        next,
                        remaining,
                        live.agent.clone(),
                        live.native_session.clone(),
                        live.host_session.clone(),
                        live.replay_uncertain,
                    )
                })
            })
        } else {
            None
        };

        if let Some((
            next,
            remaining,
            superseded_agent,
            superseded_native,
            host_session,
            replay_uncertain,
        )) = next_lane
        {
            let internal = self.mint_id("va-open");
            let open_params = failover_params(&next, &superseded_agent, &superseded_native);
            let sent_resume = open_params.get("resume").is_some();
            let open_msg = serde_json::json!({
                "jsonrpc": "2.0",
                "id": internal,
                "method": "session/open",
                "params": open_params,
            });
            match write_downstream(child_in, &open_msg) {
                Ok(()) => {
                    let last_failure = message.get("error").cloned().unwrap_or(Value::Null);
                    self.reopens.insert(
                        internal,
                        PendingReopen {
                            host_session,
                            superseded: prompt.session_id,
                            superseded_agent,
                            superseded_native,
                            current: next,
                            rest: remaining,
                            prompt: prompt.body,
                            prompt_id: prompt.host_id,
                            last_failure,
                            attempts: 1,
                            hops: Vec::new(),
                            fresh: false,
                            sent_resume,
                            replay_uncertain,
                        },
                    );
                    return None;
                }
                Err(err) => {
                    log_stderr(format!("va serve: failed writing failover open: {err}"));
                    self.pending_downstream_err = Some(err);
                }
            }
            // Restore remaining candidates if downstream open write failed.
            if let Some(live) = self.sessions.get_mut(&prompt.session_id) {
                live.rest = remaining;
                live.rest.push_front(next);
            }
        }

        self.stamp_prompt_reply(&prompt.session_id, prompt.host_id, &mut message);
        Some(message)
    }

    fn drain_lost_transport(&mut self, stdout: &mut impl Write) {
        let lost = |id: &Value, stage: &str| {
            serde_json::json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": {
                    "code": -32603,
                    "message": format!("agent_protocol_failed [{stage}]: downstream transport lost"),
                    "data": { "stage": stage, "code": "transport_error", "uncertainEffect": true }
                },
            })
        };
        for (_, open) in self.pending.drain() {
            if let Err(err) = write_line(stdout, &lost(&open.host_id, "session/open")) {
                log_stderr(format!("va serve: failed draining pending open: {err}"));
            }
        }
        for (_, reopen) in self.reopens.drain() {
            if let Err(err) = write_line(stdout, &lost(&reopen.prompt_id, "session/prompt")) {
                log_stderr(format!("va serve: failed draining pending reopen: {err}"));
            }
        }
        for (_, prompt) in self.in_flight.drain() {
            if let Err(err) = write_line(stdout, &lost(&prompt.host_id, "session/prompt")) {
                log_stderr(format!("va serve: failed draining in-flight prompt: {err}"));
            }
        }
    }
}

#[cfg(test)]
mod relay_tests {
    use super::*;

    #[test]
    fn call_keys_and_candidate_debug_preserve_boundaries() {
        let mut state = RelayState::new();
        let mut candidate = sample_candidate("sample");
        candidate.params = serde_json::json!({"token":"synthetic-redaction-marker"});
        assert!(!format!("{candidate:?}").contains("synthetic-redaction-marker"));
        state.internal_calls.insert(Value::from(1));
        assert!(!state.internal_calls.remove(&Value::from("1")));
        assert!(state.internal_calls.remove(&Value::from(1)));
    }
    fn sample_candidate(agent: &str) -> Candidate {
        Candidate {
            agent: agent.into(),
            params: serde_json::json!({}),
            custody: Custody {
                selector: "binding:b".into(),
                profile: "p".into(),
                spec_hash: "0123456789abcdef".into(),
                registry_hash: "fedcba9876543210".into(),
                va_version: env!("CARGO_PKG_VERSION"),
            },
        }
    }

    #[test]
    fn drain_lost_transport_replies_to_open_reopen_and_prompt() {
        let mut state = RelayState::new();
        let sess = session_key("sess-1").unwrap();
        let alias = session_key("alias-1").unwrap();
        let open_id = state.mint_id("open");
        state.pending.insert(
            open_id,
            PendingOpen {
                host_id: serde_json::json!(10),
                current: sample_candidate("a"),
                rest: VecDeque::new(),
                attempts: 1,
                hops: Vec::new(),
                fresh: true,
                replay_uncertain: false,
            },
        );
        let reopen_id = state.mint_id("reopen");
        state.reopens.insert(
            reopen_id,
            PendingReopen {
                host_session: alias.clone(),
                superseded: sess.clone(),
                superseded_agent: "a".into(),
                superseded_native: "native-1".into(),
                current: sample_candidate("b"),
                rest: VecDeque::new(),
                prompt: serde_json::json!({}),
                prompt_id: serde_json::json!(11),
                last_failure: serde_json::json!({}),
                attempts: 1,
                hops: Vec::new(),
                fresh: true,
                sent_resume: false,
                replay_uncertain: false,
            },
        );
        let prompt_id = state.mint_id("prompt");
        state.in_flight.insert(
            prompt_id,
            InFlightPrompt {
                session_id: sess,
                host_id: serde_json::json!(12),
                body: serde_json::json!({}),
                cancelled: false,
            },
        );

        let mut out = Vec::new();
        state.drain_lost_transport(&mut out);
        assert!(state.pending.is_empty());
        assert!(state.reopens.is_empty());
        assert!(state.in_flight.is_empty());

        let text = String::from_utf8(out).unwrap();
        let mut ids: Vec<i64> = text
            .lines()
            .map(|line| {
                serde_json::from_str::<Value>(line).unwrap()["id"]
                    .as_i64()
                    .unwrap()
            })
            .collect();
        ids.sort_unstable();
        assert_eq!(ids, vec![10, 11, 12]);
    }

    #[test]
    fn invalidate_reopens_restores_rest_tracks_late_reply_and_leaves_others() {
        let mut state = RelayState::new();
        let sess_cancel = session_key("sess-cancel").unwrap();
        let sess_keep = session_key("sess-keep").unwrap();
        let alias_cancel = session_key("alias-cancel").unwrap();
        let alias_keep = session_key("alias-keep").unwrap();
        let cancel_id = state.mint_id("reopen-cancel");
        state.reopens.insert(
            cancel_id.clone(),
            PendingReopen {
                host_session: alias_cancel.clone(),
                superseded: sess_cancel.clone(),
                superseded_agent: "a".into(),
                superseded_native: "n1".into(),
                current: sample_candidate("b"),
                rest: VecDeque::from([sample_candidate("c")]),
                prompt: serde_json::json!({}),
                prompt_id: serde_json::json!(21),
                last_failure: serde_json::json!({}),
                attempts: 1,
                hops: Vec::new(),
                fresh: true,
                sent_resume: false,
                replay_uncertain: false,
            },
        );
        let keep_id = state.mint_id("reopen-keep");
        state.reopens.insert(
            keep_id,
            PendingReopen {
                host_session: alias_keep,
                superseded: sess_keep,
                superseded_agent: "a".into(),
                superseded_native: "n2".into(),
                current: sample_candidate("b"),
                rest: VecDeque::new(),
                prompt: serde_json::json!({}),
                prompt_id: serde_json::json!(22),
                last_failure: serde_json::json!({}),
                attempts: 1,
                hops: Vec::new(),
                fresh: true,
                sent_resume: false,
                replay_uncertain: false,
            },
        );
        state.sessions.insert(
            sess_cancel.clone(),
            LiveSession {
                custody: sample_candidate("a").custody,
                agent: "a".into(),
                native_session: "n1".into(),
                rest: VecDeque::new(),
                host_session: alias_cancel.clone(),
                replay_uncertain: false,
            },
        );

        let mut out = Vec::new();
        let flow = state.invalidate_reopens_for(
            Some(&sess_cancel),
            Some(&alias_cancel),
            "cancelled",
            &mut out,
        );
        assert!(matches!(flow, ControlFlow::Continue));
        let live = state.sessions.get(&sess_cancel).unwrap();
        let remaining_agents: Vec<&str> = live.rest.iter().map(|c| c.agent.as_str()).collect();
        assert_eq!(remaining_agents, vec!["b", "c"]);
        assert!(state.cancelled_reopens.contains(&cancel_id));
        assert_eq!(state.reopens.len(), 1);
        let reply: Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(reply["id"], 21);
        assert_eq!(reply["error"]["code"], -32001);
    }

    #[test]
    fn failed_replay_removes_in_flight_prompt_preventing_duplicate_drain_reply() {
        let mut state = RelayState::new();
        let sess = session_key("sess-old").unwrap();
        let alias = session_key("alias-1").unwrap();
        let reopen = PendingReopen {
            host_session: alias,
            superseded: sess,
            superseded_agent: "a".into(),
            superseded_native: "n1".into(),
            current: sample_candidate("b"),
            rest: VecDeque::new(),
            prompt: serde_json::json!({ "jsonrpc": "2.0", "id": 77, "method": "session/prompt", "params": {} }),
            prompt_id: serde_json::json!(77),
            last_failure: serde_json::json!({}),
            attempts: 1,
            hops: Vec::new(),
            fresh: true,
            sent_resume: false,
            replay_uncertain: false,
        };
        let msg = serde_json::json!({
            "jsonrpc": "2.0",
            "id": "va-open-1",
            "result": { "sessionId": "sess-new", "nativeSessionId": "n2" }
        });
        let mut no_child = None;
        let immediate = state.handle_reopen_reply(reopen, msg, &mut no_child);
        assert!(immediate.is_some());
        assert!(state.in_flight.is_empty());
        assert!(state.take_downstream_err().is_some());

        let mut drain_out = Vec::new();
        state.drain_lost_transport(&mut drain_out);
        assert!(
            drain_out.is_empty(),
            "must not emit duplicate reply on drain"
        );
    }

    #[test]
    fn open_reply_without_session_id_fails_without_result_field() {
        let mut state = RelayState::new();
        let open = PendingOpen {
            host_id: serde_json::json!(99),
            current: sample_candidate("a"),
            rest: VecDeque::new(),
            attempts: 1,
            hops: Vec::new(),
            fresh: true,
            replay_uncertain: false,
        };
        let bad = serde_json::json!({
            "jsonrpc": "2.0",
            "id": "va-open-99",
            "result": { "sessionId": "" }
        });
        let mut no_child = None;
        let reply = state.handle_open_reply(open, bad, &mut no_child).unwrap();
        assert!(reply.get("result").is_none(), "must remove result: {reply}");
        assert!(reply.get("error").is_some(), "must emit error: {reply}");
        assert!(state.sessions.is_empty());
    }

    #[test]
    fn reopen_failure_strips_result_when_emitting_error() {
        let mut state = RelayState::new();
        let reopen = PendingReopen {
            host_session: session_key("alias-1").unwrap(),
            superseded: session_key("sess-old").unwrap(),
            superseded_agent: "a".into(),
            superseded_native: "n1".into(),
            current: sample_candidate("b"),
            rest: VecDeque::new(),
            prompt: serde_json::json!({}),
            prompt_id: serde_json::json!(42),
            last_failure: serde_json::json!({ "code": -32000, "message": "boom" }),
            attempts: 1,
            hops: Vec::new(),
            fresh: true,
            sent_resume: false,
            replay_uncertain: false,
        };
        let bad = serde_json::json!({
            "jsonrpc": "2.0",
            "id": "va-open-42",
            "result": { "sessionId": "" }
        });
        let mut no_child = None;
        let reply = state
            .handle_reopen_reply(reopen, bad, &mut no_child)
            .unwrap();
        assert!(reply.get("result").is_none(), "must remove result: {reply}");
        assert_eq!(reply["id"], 42);
        assert!(reply.get("error").is_some());
    }

    #[test]
    fn open_reply_with_both_result_and_error_fails_without_installing_session() {
        let mut state = RelayState::new();
        let open = PendingOpen {
            host_id: serde_json::json!(101),
            current: sample_candidate("a"),
            rest: VecDeque::new(),
            attempts: 1,
            hops: Vec::new(),
            fresh: true,
            replay_uncertain: false,
        };
        let contradictory = serde_json::json!({
            "jsonrpc": "2.0",
            "id": "va-open-101",
            "result": { "sessionId": "s1" },
            "error": { "code": -32000, "message": "contradictory open error" }
        });
        let mut no_child = None;
        let reply = state
            .handle_open_reply(open, contradictory, &mut no_child)
            .unwrap();
        assert!(reply.get("result").is_none(), "must strip result: {reply}");
        assert_eq!(reply["error"]["code"], -32000);
        assert_eq!(reply["id"], 101);
        assert!(state.sessions.is_empty(), "must not install session");
    }

    #[test]
    fn reopen_reply_with_both_result_and_error_fails_without_replacing_session_or_replaying() {
        let mut state = RelayState::new();
        let superseded = session_key("sess-old").unwrap();
        let alias = session_key("alias-1").unwrap();
        state.sessions.insert(
            superseded.clone(),
            LiveSession {
                custody: sample_candidate("a").custody,
                agent: "a".into(),
                native_session: "n1".into(),
                rest: VecDeque::new(),
                host_session: alias.clone(),
                replay_uncertain: false,
            },
        );
        let reopen = PendingReopen {
            host_session: alias,
            superseded: superseded.clone(),
            superseded_agent: "a".into(),
            superseded_native: "n1".into(),
            current: sample_candidate("b"),
            rest: VecDeque::new(),
            prompt: serde_json::json!({
                "jsonrpc": "2.0",
                "id": 102,
                "method": "session/prompt",
                "params": {}
            }),
            prompt_id: serde_json::json!(102),
            last_failure: serde_json::json!({ "code": -32000, "message": "prior failure" }),
            attempts: 1,
            hops: Vec::new(),
            fresh: true,
            sent_resume: false,
            replay_uncertain: false,
        };
        let contradictory = serde_json::json!({
            "jsonrpc": "2.0",
            "id": "va-open-102",
            "result": { "sessionId": "s1" },
            "error": { "code": -32001, "message": "contradictory reopen error" }
        });
        let mut no_child = None;
        let reply = state
            .handle_reopen_reply(reopen, contradictory, &mut no_child)
            .unwrap();
        assert!(reply.get("result").is_none(), "must strip result: {reply}");
        assert_eq!(reply["id"], 102);
        assert!(reply.get("error").is_some());
        assert!(state.sessions.contains_key(&superseded));
        assert!(!state.sessions.contains_key(&session_key("s1").unwrap()));
        assert!(state.in_flight.is_empty(), "must not start replay");
    }

    #[test]
    fn prompt_reply_with_both_result_and_error_strips_result_and_never_replays() {
        let mut state = RelayState::new();
        let sess = session_key("sess-1").unwrap();
        let alias = session_key("alias-1").unwrap();
        state.sessions.insert(
            sess.clone(),
            LiveSession {
                custody: sample_candidate("a").custody,
                agent: "a".into(),
                native_session: "n1".into(),
                rest: VecDeque::from([sample_candidate("b")]),
                host_session: alias,
                replay_uncertain: true,
            },
        );
        let prompt = InFlightPrompt {
            session_id: sess.clone(),
            host_id: serde_json::json!(201),
            body: serde_json::json!({
                "jsonrpc": "2.0",
                "id": 201,
                "method": "session/prompt",
                "params": {}
            }),
            cancelled: false,
        };
        let contradictory = serde_json::json!({
            "jsonrpc": "2.0",
            "id": "va-prompt-201",
            "result": { "text": "partial side effect" },
            "error": {
                "code": -32000,
                "message": "transient error after result",
                "data": { "retryable": true, "uncertainEffect": true }
            }
        });
        let mut no_child = None;
        let reply = state
            .handle_prompt_reply(prompt, contradictory, &mut no_child)
            .unwrap();
        assert!(reply.get("result").is_none(), "must strip result: {reply}");
        assert_eq!(reply["id"], 201);
        assert_eq!(reply["error"]["code"], -32000);
        assert!(state.reopens.is_empty(), "must not start failover reopen");
        assert_eq!(
            state.sessions.get(&sess).unwrap().rest.len(),
            1,
            "must not consume fallback candidate"
        );

        // Non-object error alongside result is also normalized to a valid error envelope.
        let prompt2 = InFlightPrompt {
            session_id: sess,
            host_id: serde_json::json!(202),
            body: serde_json::json!({}),
            cancelled: false,
        };
        let malformed = serde_json::json!({
            "jsonrpc": "2.0",
            "id": "va-prompt-202",
            "result": { "text": "done" },
            "error": null
        });
        let reply2 = state
            .handle_prompt_reply(prompt2, malformed, &mut no_child)
            .unwrap();
        assert!(
            reply2.get("result").is_none(),
            "must strip result: {reply2}"
        );
        assert_eq!(reply2["id"], 202);
        assert_eq!(reply2["error"]["data"]["code"], "contradictory_response");
        assert!(state.reopens.is_empty());
    }
}
#[cfg(test)]
mod tests {
    use super::*;

    /// Fixture programs must resolve on the host: open-time verification
    /// checks existence and executability, so the placeholders are real
    /// platform binaries that no test ever spawns.
    #[cfg(unix)]
    const ECHO: &str = concat!("/", "bin/echo");
    #[cfg(unix)]
    const CAT: &str = concat!("/", "bin/cat");
    #[cfg(windows)]
    const ECHO: &str = "C:/Windows/System32/whoami.exe";
    #[cfg(windows)]
    const CAT: &str = "C:/Windows/System32/findstr.exe";

    fn store(tag: &str) -> (Store, std::path::PathBuf) {
        let dir = std::env::temp_dir().join(format!("va-serve-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        (Store::open(&dir).unwrap(), dir)
    }

    /// Test keys are minted per run, never defaulted: the value still reads
    /// like a secret so resolution exercises real bytes, but nothing static
    /// ships in the test source.
    fn test_secret(label: &str) -> String {
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        format!("{label}-{}-{nonce}", std::process::id())
    }

    /// Same rule for environment-variable names a secret resolves from:
    /// minted uppercase names cannot collide with a real credential variable.
    fn test_env_name(label: &str) -> String {
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        format!(
            "VA_TEST_{}_{}_{nonce}",
            label.to_uppercase().replace('-', "_"),
            std::process::id()
        )
    }

    fn seed(store: &Store) {
        let doc: awp::RegistryDocument = serde_json::from_value(serde_json::json!({
            "agents": { "a": { "id": "a", "lane": "cli",
                "command": { "program": ECHO, "args": ["hi"],
                    "env": { "sanitized": { "inherit": [], "set": {} } } } } },
            "profiles": { "p": { "agent": "a", "model": "m0" } },
            "bindings": { "worker": { "profile": "p", "prompt": "do it" } }
        }))
        .unwrap();
        store.save(&doc, "set").unwrap();
    }

    #[test]
    fn open_resolves_binding_and_pins_custody() {
        let (s, dir) = store("binding");
        seed(&s);
        let params = serde_json::json!({
            "binding": "worker", "cwd": "/tmp/w", "options": {"model": "m1"}
        });
        let (params, custody) = open_params(&s, params.as_object().unwrap()).unwrap();
        assert_eq!(params["cwd"], "/tmp/w");
        assert_eq!(params["options"]["model"], "m1");
        assert!(params["spec"]["command"]["program"].as_str().is_some());
        assert!(params.get("binding").is_none()); // selector never leaks downstream
        assert_eq!(custody.selector, "binding:worker");
        assert_eq!(custody.profile, "p");
        assert_eq!(custody.spec_hash.len(), 16);
        assert_eq!(
            custody.registry_hash,
            fnv1a_hex(&std::fs::read(s.registry_path()).unwrap())
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn chain_pins_exact_snapshot_bytes_before_and_after_first_seal() {
        let (s, dir) = store("pre-seal");
        seed(&s);
        let compact = serde_json::to_vec(&s.load().unwrap()).unwrap();
        std::fs::write(s.registry_path(), &compact).unwrap();
        std::fs::remove_file(s.seal_meta_path()).unwrap();
        std::fs::remove_file(s.sealed_copy_path()).unwrap();

        let params = serde_json::json!({"profile": "p"});
        let (open, custody) = open_params(&s, params.as_object().unwrap()).unwrap();
        assert_eq!(open["spec"]["command"]["program"], ECHO);
        assert_eq!(custody.registry_hash, fnv1a_hex(&compact));
        assert!(!s.seal_meta_path().exists());

        s.seal("seal").unwrap();
        let resolved =
            resolve_virtual_chain(&s, Selector::Profile("p"), None, None, |_, _| None).unwrap();
        assert_eq!(resolved[0].agent.spec().command.program, ECHO);
        assert_eq!(resolved[0].custody.registry_hash, fnv1a_hex(&compact));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn chain_pins_the_cleaned_snapshot_even_if_retirement_cannot_persist() {
        let (s, dir) = store("failed-prune");
        seed(&s);
        let cleaned = std::fs::read(s.registry_path()).unwrap();
        let mut doc = s.load().unwrap();
        let mut expired = doc.profiles["p"].clone();
        expired.retires_at = Some("2000-01-01".into());
        doc.profiles.insert("expired".into(), expired);
        s.save(&doc, "set").unwrap();
        let original = std::fs::read(s.registry_path()).unwrap();
        // Unique staging no longer uses registry.json.tmp. Make the history
        // index unwritable to exercise the same pre-publication failure.
        std::fs::remove_file(s.index_path()).unwrap();
        std::fs::create_dir(s.index_path()).unwrap();

        let params = serde_json::json!({"binding": "worker"});
        let chain = open_chain(&s, params.as_object().unwrap()).unwrap();
        assert_eq!(chain[0].custody.profile, "p");
        assert_eq!(chain[0].custody.registry_hash, fnv1a_hex(&cleaned));
        assert_eq!(std::fs::read(s.registry_path()).unwrap(), original);
        assert!(!s.load().unwrap().profiles.contains_key("expired"));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn patch_merges_without_touching_the_stored_document() {
        let (s, dir) = store("patch");
        seed(&s);
        let params = serde_json::json!({
            "profile": "p",
            "patch": {"model": "override", "effort": "high"}
        });
        let (params, _) = open_params(&s, params.as_object().unwrap()).unwrap();
        assert!(params["spec"].is_object());
        // The stored document keeps its original model — patch is per-request.
        let doc = s.load().unwrap();
        assert_eq!(doc.profiles["p"].model.as_deref(), Some("m0"));
        let _ = std::fs::remove_dir_all(dir);
    }

    /// Two agent lanes plus a binding whose primary candidate expired: the
    /// chain resolves the fallback profile, and `patch` tunes the profile
    /// that actually serves.
    fn seed_chain(store: &Store) {
        let doc: awp::RegistryDocument = serde_json::from_value(serde_json::json!({
            "agents": {
                "a": { "id": "a", "lane": "cli",
                    "command": { "program": ECHO, "args": [],
                        "env": { "sanitized": { "inherit": [], "set": {} } } } },
                "b": { "id": "b", "lane": "cli",
                    "command": { "program": CAT, "args": [],
                        "env": { "sanitized": { "inherit": [], "set": {} } } } }
            },
            "profiles": {
                "p": { "agent": "a" },
                "q": { "agent": "b" }
            },
            "bindings": {
                "worker": {
                    "profile": "p",
                    "availability": { "notAfter": "2000-01-01" },
                    "fallbacks": ["q"]
                },
                "duo": { "profile": "p", "fallbacks": ["q"] },
                "spent": {
                    "profile": "p",
                    "availability": { "notAfter": "2000-01-01" },
                    "fallbacks": [
                        { "profile": "q", "availability": { "notAfter": "2000-01-01" } }
                    ]
                }
            }
        }))
        .unwrap();
        store.save(&doc, "set").unwrap();
    }

    #[test]
    fn expired_primary_resolves_the_fallback_candidate() {
        let (s, dir) = store("chain-open");
        seed_chain(&s);
        let params = serde_json::json!({ "binding": "worker" });
        let (params, custody) = open_params(&s, params.as_object().unwrap()).unwrap();
        assert_eq!(params["spec"]["command"]["program"].as_str(), Some(CAT));
        // The pin names the candidate that serves, not the expired primary.
        assert_eq!(custody.profile, "q");
        let _ = std::fs::remove_dir_all(dir);
    }

    /// A live chain resolves every candidate in order — primary first —
    /// so the relay can walk the list when an open fails downstream.
    #[test]
    fn chain_orders_live_candidates_primary_first() {
        let (s, dir) = store("chain-order");
        seed_chain(&s);
        let params = serde_json::json!({ "binding": "duo" });
        let chain = open_chain(&s, params.as_object().unwrap()).unwrap();
        assert_eq!(chain.len(), 2);
        assert_eq!(chain[0].custody.profile, "p");
        assert_eq!(chain[1].custody.profile, "q");
        assert_eq!(
            chain[0].params["spec"]["command"]["program"].as_str(),
            Some(ECHO)
        );
        assert_eq!(
            chain[1].params["spec"]["command"]["program"].as_str(),
            Some(CAT)
        );
        // Distinct candidates pin distinct spec hashes under one selector.
        assert_ne!(chain[0].custody.spec_hash, chain[1].custody.spec_hash);
        assert_eq!(chain[0].custody.selector, "binding:duo");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn chain_custody_stays_with_the_loaded_snapshot_during_rotation() {
        let (s, dir) = store("rotate");
        seed_chain(&s);
        let before = std::fs::read(s.registry_path()).unwrap();
        let mut next = s.load().unwrap();
        next.agents.get_mut("a").unwrap().spec.command.program = CAT.into();
        let chain = resolve_virtual_chain(&s, Selector::Binding("duo"), None, None, |id, _| {
            if id == "a" {
                s.save(&next, "rotate").unwrap();
            }
            None
        })
        .unwrap();
        let after = std::fs::read(s.registry_path()).unwrap();
        assert_ne!(before, after);
        assert_eq!(chain.len(), 2);
        assert_eq!(chain[0].agent.spec().command.program, ECHO);
        for candidate in chain {
            assert_eq!(candidate.custody.registry_hash, fnv1a_hex(&before));
        }

        let params = serde_json::json!({"binding": "duo"});
        let reopened = open_chain(&s, params.as_object().unwrap()).unwrap();
        assert_eq!(reopened.len(), 2);
        assert_eq!(reopened[0].params["spec"]["command"]["program"], CAT);
        for candidate in reopened {
            assert_eq!(candidate.custody.registry_hash, fnv1a_hex(&after));
        }
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn lane_alternates_precede_the_next_profile_and_carry_the_patch() {
        let (s, dir) = store("lane-alternates");
        seed_chain(&s);
        let mut doc = s.load().unwrap();
        let alternate = serde_json::from_value(serde_json::json!({
            "id": "a", "lane": "acp",
            "command": {"program": CAT, "args": [],
                "env": {"sanitized": {"inherit": [], "set": {}}}}
        }))
        .unwrap();
        doc.agents.get_mut("a").unwrap().alternates.push(alternate);
        s.save(&doc, "set").unwrap();
        let before = std::fs::read(s.registry_path()).unwrap();
        let servers = serde_json::json!([{
            "name": "task-tools", "command": CAT, "args": [], "env": []
        }]);
        let params = serde_json::json!({
            "binding": "duo", "cwd": "/tmp/workspace",
            "patch": {"mcpServers": servers}, "options": {"model": "explicit"}
        });
        let chain = open_chain(&s, params.as_object().unwrap()).unwrap();
        // Both cli variants (p's primary and q's whole agent) cannot
        // register the patched MCP servers, so they leave the failover
        // order; the acp alternate is the only candidate that can serve.
        assert_eq!(chain.len(), 1);
        assert_eq!(
            chain
                .iter()
                .map(|c| c.custody.profile.as_str())
                .collect::<Vec<_>>(),
            ["p"]
        );
        assert_eq!(chain[0].params["spec"]["lane"], "acp");
        assert_eq!(chain[0].params["spec"]["mcp_servers"], servers);
        for candidate in &chain {
            assert_eq!(candidate.params["cwd"], "/tmp/workspace");
            assert_eq!(candidate.params["options"]["model"], "explicit");
        }
        assert_eq!(std::fs::read(s.registry_path()).unwrap(), before);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// A cli lane cannot register the session's MCP servers: when the
    /// chain still holds a servable candidate, the refused lane leaves the
    /// failover order instead of standing last where its guaranteed
    /// refusal would mask the real last failure. A chain with nothing
    /// else keeps one refused candidate so a4aa still answers with the
    /// stable `agent_mcp_server_invalid` code.
    #[test]
    fn cli_lane_without_mcp_surface_leaves_the_chain_unless_alone() {
        let (s, dir) = store("cli-mcp-order");
        let mut doc = awp::RegistryDocument::default();
        let acp: a4aa::AgentSpec = serde_json::from_value(serde_json::json!({
            "id": "dual", "lane": "acp",
            "command": {"program": CAT, "args": ["acp"],
                "env": {"sanitized": {"inherit": [], "set": {}}}}
        }))
        .unwrap();
        let cli: a4aa::AgentSpec = serde_json::from_value(serde_json::json!({
            "id": "dual", "lane": "cli", "promptChannel": "arg-only",
            "command": {"program": ECHO, "args": ["{prompt}"],
                "env": {"sanitized": {"inherit": [], "set": {}}}}
        }))
        .unwrap();
        let mut entry = awp::AgentEntry::single(acp);
        entry.alternates.push(cli);
        doc.agents.insert("dual".into(), entry);
        doc.profiles.insert(
            "p".into(),
            serde_json::from_value(serde_json::json!({"agent": "dual"})).unwrap(),
        );
        doc.bindings.insert(
            "worker".into(),
            serde_json::from_value(serde_json::json!({"profile": "p"})).unwrap(),
        );
        s.save(&doc, "set").unwrap();

        let servers = serde_json::json!([{
            "name": "task-tools", "command": CAT, "args": [], "env": []
        }]);
        let params = serde_json::json!({
            "binding": "worker", "patch": {"mcpServers": servers}
        });
        let chain = open_chain(&s, params.as_object().unwrap()).unwrap();
        assert_eq!(chain.len(), 1);
        assert_eq!(chain[0].params["spec"]["lane"], "acp");

        // The same agent with only the cli lane: the refused candidate
        // stays so a4aa emits the typed refusal instead of a resolve error.
        let mut doc = s.load().unwrap();
        let only_cli = doc.agents.get_mut("dual").unwrap();
        only_cli.spec = only_cli.alternates.pop().unwrap();
        s.save(&doc, "set").unwrap();
        let chain = open_chain(&s, params.as_object().unwrap()).unwrap();
        assert_eq!(chain.len(), 1);
        assert_eq!(chain[0].params["spec"]["lane"], "cli");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn mcp_patch_uses_acp_when_the_sdk_primary_cannot_register_tools() {
        let (s, dir) = store("sdk-acp-mcp");
        let mut unit = awp::preset::instantiate("dsh", "p").unwrap();
        let entry = &mut unit.agent;
        for spec in std::iter::once(&mut entry.spec).chain(entry.alternates.iter_mut()) {
            spec.command.program = CAT.into();
        }
        let mut doc = awp::RegistryDocument::default();
        doc.agents.insert(unit.agent.spec.id.clone(), unit.agent);
        doc.profiles.insert("p".into(), unit.profile);
        s.save(&doc, "set").unwrap();
        let params = serde_json::json!({
            "profile": "p", "patch": {"mcpServers": [{
                "name": "task-tools", "command": CAT, "args": [], "env": []
            }]}
        });
        let chain = open_chain(&s, params.as_object().unwrap()).unwrap();
        assert_eq!(chain.len(), 1);
        assert_eq!(chain[0].params["spec"]["lane"], "acp");
        assert_eq!(
            chain[0].params["spec"]["command"]["args"],
            serde_json::json!(["acp"])
        );
        assert_eq!(
            chain[0].params["spec"]["mcp_servers"][0]["name"],
            "task-tools"
        );
        assert_eq!(chain[0].custody.profile, "p");
        let _ = std::fs::remove_dir_all(dir);
    }

    /// The warden incident, replayed at the custody layer: codex-auto's
    /// entry is regenerated from card specs over the existing one. With
    /// host declarations carried across the rewrite, the rpc lane still
    /// admits the session's MCP servers instead of failing admission and
    /// degrading the open to the cli alternate that cannot serve them.
    #[test]
    fn rematerialized_codex_keeps_the_rpc_lane_for_mcp_opens() {
        let (s, dir) = store("codex-rpc-mcp");
        let mut doc = awp::RegistryDocument::default();
        awp::preset::apply_preset(&mut doc, "p", "codex").unwrap();
        {
            let entry = doc.agents.get_mut("codex-auto").unwrap();
            let a4aa::LaneSpec::Rpc(rpc) = &mut entry.spec.lane else {
                panic!("codex drives the rpc lane");
            };
            rpc.mcp_config.as_mut().unwrap().tools_approval_servers = vec!["example-mcp".into()];
        }
        s.save(&doc, "set").unwrap();

        // The registry rewrite: preset re-materialization over the entry.
        let mut doc = s.load().unwrap();
        awp::preset::apply_preset(&mut doc, "p2", "codex").unwrap();
        // Deterministic programs: open-time verification checks resolution.
        {
            let entry = doc.agents.get_mut("codex-auto").unwrap();
            for spec in std::iter::once(&mut entry.spec).chain(entry.alternates.iter_mut()) {
                spec.command.program = CAT.into();
            }
        }
        s.save(&doc, "set").unwrap();

        let params = serde_json::json!({
            "profile": "p", "patch": {"mcpServers": [{
                "name": "example-mcp", "command": CAT, "args": [], "env": []
            }]}
        });
        let chain = open_chain(&s, params.as_object().unwrap()).unwrap();
        assert_eq!(chain[0].params["spec"]["lane"], "rpc");
        assert_eq!(
            chain[0].params["spec"]["mcpConfig"]["toolsApprovalServers"],
            serde_json::json!(["example-mcp"])
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn fully_expired_chain_reports_no_candidate() {
        let (s, dir) = store("chain-spent");
        seed_chain(&s);
        let params = serde_json::json!({ "binding": "spent" });
        let err = open_chain(&s, params.as_object().unwrap()).unwrap_err();
        assert!(err.to_string().contains("no candidate available"));
        let _ = std::fs::remove_dir_all(dir);
    }

    /// Differently-tuned candidates behind one binding: restating the
    /// primary's declared tuning must not pin it onto the fallback —
    /// each candidate serves with the tuning its profile declares.
    #[test]
    fn restated_tuning_lets_each_candidate_serve_its_own() {
        let (s, dir) = store("tuned-chain");
        let doc: awp::RegistryDocument = serde_json::from_value(serde_json::json!({
            "agents": {
                "a": { "id": "a", "lane": "cli",
                    "args": ["-m", "{model}", "-e", "{effort}"],
                    "command": { "program": ECHO, "args": [],
                        "env": { "sanitized": { "inherit": [], "set": {} } } } },
                "b": { "id": "b", "lane": "cli",
                    "args": ["-m", "{model}", "-e", "{effort}"],
                    "command": { "program": CAT, "args": [],
                        "env": { "sanitized": { "inherit": [], "set": {} } } } }
            },
            "profiles": {
                "p": { "agent": "a", "model": "m-p", "effort": "high" },
                "q": { "agent": "b", "model": "m-q", "effort": "low" }
            },
            "bindings": { "duo": { "profile": "p", "fallbacks": ["q"] } }
        }))
        .unwrap();
        s.save(&doc, "set").unwrap();

        // The host restates the binding's declared tuning — both
        // candidates still serve their own declared values.
        let params = serde_json::json!({
            "binding": "duo", "options": {"model": "m-p", "effort": "high"}
        });
        let chain = open_chain(&s, params.as_object().unwrap()).unwrap();
        assert_eq!(chain[0].params["options"]["model"], "m-p");
        assert_eq!(chain[0].params["options"]["effort"], "high");
        assert_eq!(chain[1].params["options"]["model"], "m-q");
        assert_eq!(chain[1].params["options"]["effort"], "low");

        // A genuine override (differing from the primary's declaration)
        // pins every candidate — the role stays identically tuned.
        let params = serde_json::json!({
            "binding": "duo", "options": {"model": "m-x"}
        });
        let chain = open_chain(&s, params.as_object().unwrap()).unwrap();
        assert_eq!(chain[0].params["options"]["model"], "m-x");
        assert_eq!(chain[1].params["options"]["model"], "m-x");
        // ... while unstated fields still gap-fill per candidate.
        assert_eq!(chain[1].params["options"]["effort"], "low");

        // No request tuning at all: declarations carry the session.
        let params = serde_json::json!({ "binding": "duo" });
        let chain = open_chain(&s, params.as_object().unwrap()).unwrap();
        assert_eq!(chain[0].params["options"]["model"], "m-p");
        assert_eq!(chain[1].params["options"]["effort"], "low");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn patch_lands_on_the_serving_candidate() {
        let (s, dir) = store("chain-patch");
        seed_chain(&s);
        let params = serde_json::json!({
            "binding": "worker",
            "patch": { "env": { "TUNED": "1" } }
        });
        let (params, _) = open_params(&s, params.as_object().unwrap()).unwrap();
        // The fallback serves, so its env carries the patch — a patch that
        // only reached the expired primary would drop silently.
        assert_eq!(
            params["spec"]["command"]["env"]["sanitized"]["set"]["TUNED"].as_str(),
            Some("1")
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn missing_selector_and_unknown_binding_fail() {
        let (s, dir) = store("bad");
        seed(&s);
        let empty = serde_json::json!({});
        assert!(open_params(&s, empty.as_object().unwrap()).is_err());
        let both = serde_json::json!({"profile": "p", "binding": "worker"});
        assert!(open_params(&s, both.as_object().unwrap()).is_err());
        let unknown = serde_json::json!({"binding": "nope"});
        assert!(open_params(&s, unknown.as_object().unwrap()).is_err());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn resolve_spec_env_handles_inherit_all_and_drops_unresolved() {
        const SOURCE: &str = "VA_TEST_RECIPE_SOURCE";
        let Ok(env_source) = std::env::var(SOURCE) else {
            let name = test_env_name("env-source");
            let child = Command::new(std::env::current_exe().unwrap())
                .args(["--exact", std::thread::current().name().unwrap()])
                .env(SOURCE, &name)
                .env(&name, test_secret("resolved-token"))
                .env_remove("UNSET_PROXY_VAR_999")
                .status()
                .unwrap();
            assert!(child.success());
            return;
        };
        let token_recipe = test_env_name("token-recipe");
        let resolved = std::env::var(&env_source).unwrap();
        let api_token = test_env_name("api-token");
        let mut secrets = std::collections::BTreeMap::new();
        secrets.insert(
            token_recipe.clone(),
            vec![awp::SecretRecipe::Env {
                env: env_source.clone(),
            }],
        );

        let mut spec = serde_json::json!({
            "command": {
                "env": {
                    "inheritAll": {
                        "set": {
                            (api_token.clone()): {"secret": {"secret": token_recipe}},
                            "OPTIONAL_PROXY": {"hostEnv": {"host_env": "UNSET_PROXY_VAR_999"}},
                            "STATIC_VAL": "literal"
                        }
                    }
                }
            },
            "authKey": {"hostEnv": {"host_env": &api_token}}
        });

        resolve_spec_env(&mut spec, &secrets);

        let set = spec["command"]["env"]["inheritAll"]["set"]
            .as_object()
            .unwrap();
        assert_eq!(set[api_token.as_str()].as_str(), Some(resolved.as_str()));
        assert_eq!(set["STATIC_VAL"].as_str(), Some("literal"));
        assert!(!set.contains_key("OPTIONAL_PROXY"));
    }

    #[test]
    fn an_owned_session_address_reaches_only_its_owning_agent() {
        let (s, dir) = store("address");
        seed_chain(&s);
        // `duo` resolves [p on agent a, q on agent b]: the address owned
        // by agent b skips the primary entirely.
        let params = serde_json::json!({
            "binding": "duo",
            "resume": {"agent": "b", "session": "ses-b-1"}
        });
        let chain = open_chain(&s, params.as_object().unwrap()).unwrap();
        assert_eq!(chain.len(), 2);
        assert_eq!(chain[0].agent, "a");
        assert!(chain[0].params.get("resume").is_none());
        assert_eq!(chain[1].agent, "b");
        assert_eq!(chain[1].params["resume"].as_str(), Some("ses-b-1"));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_bare_session_id_attaches_to_the_first_candidate_only() {
        let (s, dir) = store("bare");
        seed_chain(&s);
        let params = serde_json::json!({
            "binding": "duo",
            "resume": "ses-legacy"
        });
        let chain = open_chain(&s, params.as_object().unwrap()).unwrap();
        assert_eq!(chain[0].params["resume"].as_str(), Some("ses-legacy"));
        assert!(chain[1].params.get("resume").is_none());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn an_address_without_its_owner_in_chain_attaches_nowhere() {
        let (s, dir) = store("ownerless");
        seed_chain(&s);
        let params = serde_json::json!({
            "binding": "duo",
            "resume": {"agent": "codex", "session": "rollout-1"}
        });
        let chain = open_chain(&s, params.as_object().unwrap()).unwrap();
        assert!(chain.iter().all(|c| c.params.get("resume").is_none()));
        let _ = std::fs::remove_dir_all(dir);
    }

    fn candidate(agent: &str, profile: &str, resume: Option<&str>) -> Candidate {
        let mut params = serde_json::json!({"spec": {"command": {}}});
        if let Some(resume) = resume {
            params["resume"] = serde_json::json!(resume);
        }
        Candidate {
            agent: agent.to_string(),
            params,
            custody: Custody {
                selector: "binding:worker".into(),
                profile: profile.to_string(),
                spec_hash: "0".repeat(16),
                registry_hash: "0".repeat(16),
                va_version: "test",
            },
        }
    }

    #[test]
    fn failover_reattaches_the_superseded_session_to_the_same_agent_only() {
        let same = candidate("a", "p", Some("ancestor"));
        let params = failover_params(&same, "a", "ses-current");
        // The superseded session's own id replaces whatever ancestor
        // binding the original open carried.
        assert_eq!(params["resume"].as_str(), Some("ses-current"));

        let foreign = candidate("b", "q", Some("ancestor"));
        let params = failover_params(&foreign, "a", "ses-current");
        assert!(params.get("resume").is_none());
    }

    #[test]
    fn stale_session_refusals_are_typed_not_sniffed() {
        let typed = serde_json::json!({"error": {"data": {"code": "agent_session_not_found"}}});
        assert!(stale_session_refusal(&typed["error"]));
        let unsupported =
            serde_json::json!({"error": {"data": {"code": "agent_session_resume_unsupported"}}});
        assert!(stale_session_refusal(&unsupported["error"]));
        let quota = serde_json::json!({"error": {"data": {"code": "agent_quota_exhausted"}}});
        assert!(!stale_session_refusal(&quota["error"]));
    }

    #[test]
    fn a_spent_chain_annotates_attempts_and_the_hop_ledger() {
        let custody = Custody {
            selector: "binding:worker".into(),
            profile: "p".into(),
            spec_hash: "0".repeat(16),
            registry_hash: "0".repeat(16),
            va_version: "test",
        };
        let refusal = serde_json::json!({
            "data": {"code": "agent_session_not_found", "stage": "session/open"}
        });
        let hops = vec![hop_record(&custody, &refusal)];
        let mut error = serde_json::json!({"code": -32603, "message": "refused"});
        annotate_chain_failure(&mut error, 3, &hops);
        assert_eq!(error["data"]["attempts"], 3);
        assert_eq!(error["data"]["hops"][0]["profile"], "p");
        assert_eq!(error["data"]["hops"][0]["code"], "agent_session_not_found");
    }

    #[cfg(unix)]
    #[test]
    fn resolve_virtual_chain_verifies_seal_stamps_program_and_walks_cooldowns() {
        use std::os::unix::fs::PermissionsExt;
        let root = std::env::temp_dir().join(format!("va-inproc-chain-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        assert!(Store::open_if_present(&root).unwrap().is_none());

        let store = Store::open(&root).unwrap();
        let bundle_bin = root.join("app-bundle-agent");
        std::fs::write(&bundle_bin, "#!/bin/sh\nexit 0\n").unwrap();
        std::fs::set_permissions(&bundle_bin, std::fs::Permissions::from_mode(0o755)).unwrap();

        let doc: awp::RegistryDocument = serde_json::from_value(serde_json::json!({
            "agents": {
                "bundled-agent": {
                    "id": "bundled-agent",
                    "lane": "acp",
                    "command": { "program": "not-on-path-bundled-cli", "args": ["acp"] }
                }
            },
            "profiles": {
                "primary-p": { "agent": "bundled-agent", "model": "m-primary", "instructions": "Be primary." },
                "backup-p": { "agent": "bundled-agent", "model": "m-backup", "instructions": "Be backup." }
            },
            "bindings": {
                "reviewer": {
                    "profile": "primary-p",
                    "prompt": "Audit diff.",
                    "fallbacks": ["backup-p"]
                }
            }
        }))
        .unwrap();
        store.save(&doc, "test-setup").unwrap();
        let reopened = Store::open_if_present(&root).unwrap().unwrap();
        let now = awp::jiff::Timestamp::now();
        let chain = resolve_virtual_chain_at(
            &reopened,
            Selector::Binding("reviewer"),
            None,
            None,
            &now,
            |_, _| Some(bundle_bin.clone()),
        )
        .unwrap();
        assert_eq!(chain.len(), 2);
        assert_eq!(chain[0].custody.profile, "primary-p");
        assert_eq!(chain[1].custody.profile, "backup-p");
        assert_eq!(
            chain[0].agent.spec().command.program,
            bundle_bin.to_string_lossy()
        );
        assert!(chain[0]
            .agent
            .profile()
            .instructions
            .as_deref()
            .unwrap_or_default()
            .contains("Audit diff."));

        let mut book = awp::CooldownBook::new();
        let mut quota = a4aa::AdapterError::permanent("agent_quota_exhausted", "session/prompt");
        quota.failure_class = Some(a4aa::FailureClass::QuotaExhausted);
        book.record(chain[0].agent.profile(), &quota, &now);
        let cooled = resolve_virtual_chain_at(
            &reopened,
            Selector::Binding("reviewer"),
            None,
            Some(&book),
            &now,
            |_, _| Some(bundle_bin.clone()),
        )
        .unwrap();
        assert_eq!(cooled.len(), 1);
        assert_eq!(cooled[0].custody.profile, "backup-p");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn parse_error_reply_is_jsonrpc_32700_and_never_leaks_payload() {
        let marker = test_secret("parse-err-marker");
        let raw = format!(r#"{{"jsonrpc":"2.0","id":1,"secret":"{marker}",}}"#);
        let err = serde_json::from_str::<Value>(&raw).unwrap_err();
        let reply = parse_error_reply(&err);
        assert_eq!(reply["jsonrpc"], "2.0");
        assert!(reply["id"].is_null());
        assert_eq!(reply["error"]["code"], -32700);
        assert_eq!(reply["error"]["message"], "Invalid JSON request.");
        assert_eq!(reply["error"]["data"]["stage"], "parse");
        let detail = reply["error"]["data"]["detail"].as_str().unwrap();
        assert!(detail.contains("syntax error"), "{detail}");
        assert!(!reply.to_string().contains(&marker), "{reply}");

        let eof = serde_json::from_str::<Value>(r#"{"jsonrpc":"2.0""#).unwrap_err();
        let eof_reply = parse_error_reply(&eof);
        assert_eq!(eof_reply["error"]["code"], -32700);
        assert!(eof_reply["error"]["data"]["detail"]
            .as_str()
            .unwrap()
            .contains("unexpected end of input"));
    }
}
