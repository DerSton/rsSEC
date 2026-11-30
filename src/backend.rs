use std::collections::{BTreeMap, HashMap};
use std::error::Error as StdError;
use std::str::FromStr;
use std::sync::Arc;
use std::sync::mpsc::{self, Receiver, Sender};
use std::thread;
use std::time::Duration;

use desec::api::rrsets::{BulkPatch, Rrset};
use desec::api::tokens::{NewTokenPolicy, Token, TokenUpdate};
use desec::{Client, Error as DesecError, RecordType, Subname};
use eframe::egui;
use tokio::sync::RwLock;
use uuid::Uuid;

use crate::model::{DiffOp, DomainSummary, RrsetData, RrsetKey};
use crate::token::scrub_secret;
use crate::token_model::{PolicyApiOp, PolicyRule, TokenInfo};

type ClientsMap = Arc<RwLock<HashMap<String, Client>>>;

#[derive(Debug)]
pub enum BackendCommand {
    Connect {
        account_id: String,
        token: String,
    },
    Disconnect {
        account_id: String,
    },
    FetchDomains {
        account_id: String,
    },
    FetchZone {
        account_id: String,
        domain: String,
        minimum_ttl: u32,
    },
    ApplyChanges {
        account_id: String,
        domain: String,
        minimum_ttl: u32,
        ops: Vec<DiffOp>,
    },
    FetchTokens {
        account_id: String,
    },
    FetchTokenPolicies {
        account_id: String,
        token_id: Uuid,
    },
    CreateToken {
        account_id: String,
        update: TokenUpdate,
        initial_policies: Vec<NewTokenPolicy>,
    },
    SaveTokenAndPolicies {
        account_id: String,
        token_id: Uuid,
        token_update: Option<TokenUpdate>,
        policy_ops: Vec<PolicyApiOp>,
        policies_first: bool,
    },
    DeleteToken {
        account_id: String,
        token_id: Uuid,
    },
}

#[derive(Debug)]
pub enum BackendEvent {
    Connected {
        account_id: String,
        email: Option<String>,
        domains: Vec<DomainSummary>,
    },
    DomainsLoaded {
        account_id: String,
        domains: Vec<DomainSummary>,
    },
    ZoneLoaded {
        account_id: String,
        domain: String,
        minimum_ttl: u32,
        rrsets: BTreeMap<RrsetKey, RrsetData>,
    },
    ChangesApplied {
        account_id: String,
        domain: String,
        minimum_ttl: u32,
        applied_count: usize,
        rrsets: Option<BTreeMap<RrsetKey, RrsetData>>,
        warning: Option<String>,
    },
    TokensLoaded {
        account_id: String,
        tokens: Vec<TokenInfo>,
    },
    TokensPermissionDenied {
        account_id: String,
    },
    TokenPoliciesLoaded {
        account_id: String,
        token_id: Uuid,
        policies: Vec<PolicyRule>,
    },
    TokenCreated {
        account_id: String,
        token: TokenInfo,
        secret: Option<String>,
        policies: Vec<PolicyRule>,
        warning: Option<String>,
    },
    TokenSaved {
        account_id: String,
        token: TokenInfo,
        policies: Vec<PolicyRule>,
    },
    TokenDeleted {
        account_id: String,
        token_id: Uuid,
    },
    TokenError {
        account_id: String,
        token_id: Option<Uuid>,
        context: String,
        message: String,
    },
    Error {
        account_id: String,
        domain: Option<String>,
        context: String,
        message: String,
    },
}

pub struct BackendHandle {
    cmd_tx: Sender<BackendCommand>,
    event_rx: Receiver<BackendEvent>,
}

impl BackendHandle {
    pub fn spawn(ctx: egui::Context) -> Self {
        let (cmd_tx, cmd_rx) = mpsc::channel();
        let (event_tx, event_rx) = mpsc::channel();

        thread::Builder::new()
            .name("rssec-backend".to_owned())
            .spawn(move || {
                let runtime = tokio::runtime::Builder::new_multi_thread()
                    .worker_threads(2)
                    .enable_all()
                    .build()
                    .expect("failed to create tokio runtime");

                runtime.block_on(worker_loop(cmd_rx, event_tx, ctx));
            })
            .expect("failed to spawn backend thread");

        Self { cmd_tx, event_rx }
    }

    pub fn send(&self, cmd: BackendCommand) {
        let _ = self.cmd_tx.send(cmd);
    }

    pub fn try_recv(&self) -> Option<BackendEvent> {
        self.event_rx.try_recv().ok()
    }
}

async fn worker_loop(
    cmd_rx: Receiver<BackendCommand>,
    event_tx: Sender<BackendEvent>,
    ctx: egui::Context,
) {
    let clients: ClientsMap = Arc::new(RwLock::new(HashMap::new()));

    while let Ok(cmd) = cmd_rx.recv() {
        if let BackendCommand::Disconnect { account_id } = cmd {
            clients.write().await.remove(&account_id);
            continue;
        }

        let clients = Arc::clone(&clients);
        let event_tx = event_tx.clone();
        let ctx = ctx.clone();

        tokio::spawn(async move {
            let event = match cmd {
                BackendCommand::Connect {
                    account_id,
                    mut token,
                } => {
                    let ev = handle_connect(&clients, account_id, &token).await;
                    scrub_secret(&mut token);
                    ev
                }
                BackendCommand::FetchDomains { account_id } => {
                    handle_fetch_domains(&clients, account_id).await
                }
                BackendCommand::FetchZone {
                    account_id,
                    domain,
                    minimum_ttl,
                } => handle_fetch_zone(&clients, account_id, domain, minimum_ttl).await,
                BackendCommand::ApplyChanges {
                    account_id,
                    domain,
                    minimum_ttl,
                    ops,
                } => handle_apply_changes(&clients, account_id, domain, minimum_ttl, ops).await,
                BackendCommand::FetchTokens { account_id } => {
                    handle_fetch_tokens(&clients, account_id).await
                }
                BackendCommand::FetchTokenPolicies {
                    account_id,
                    token_id,
                } => handle_fetch_token_policies(&clients, account_id, token_id).await,
                BackendCommand::CreateToken {
                    account_id,
                    update,
                    initial_policies,
                } => handle_create_token(&clients, account_id, update, initial_policies).await,
                BackendCommand::SaveTokenAndPolicies {
                    account_id,
                    token_id,
                    token_update,
                    policy_ops,
                    policies_first,
                } => {
                    handle_save_token_and_policies(
                        &clients,
                        account_id,
                        token_id,
                        token_update,
                        policy_ops,
                        policies_first,
                    )
                    .await
                }
                BackendCommand::DeleteToken {
                    account_id,
                    token_id,
                } => handle_delete_token(&clients, account_id, token_id).await,
                BackendCommand::Disconnect { .. } => unreachable!(),
            };

            let _ = event_tx.send(event);
            ctx.request_repaint();
        });
    }
}

async fn get_client(clients: &ClientsMap, account_id: &str) -> Option<Client> {
    clients.read().await.get(account_id).cloned()
}

async fn handle_connect(clients: &ClientsMap, account_id: String, token: &str) -> BackendEvent {
    let new_client = match Client::builder()
        .token(token.trim())
        .timeout(Duration::from_secs(30))
        .build()
    {
        Ok(c) => c,
        Err(err) => {
            return BackendEvent::Error {
                account_id,
                domain: None,
                context: "Connect".to_owned(),
                message: err.to_string(),
            };
        }
    };

    match fetch_domains(&new_client).await {
        Ok(domains) => {
            // `GET /auth/account/` requires `perm_manage_tokens`; scoped DNS tokens return 403,
            // so treat account metadata lookup as best-effort and fall back cleanly.
            let email = new_client.account().get().await.ok().map(|acc| acc.email);
            clients.write().await.insert(account_id.clone(), new_client);
            BackendEvent::Connected {
                account_id,
                email,
                domains,
            }
        }
        Err(err) => BackendEvent::Error {
            account_id,
            domain: None,
            context: "Connect".to_owned(),
            message: format_desec_error(&err, None),
        },
    }
}

async fn handle_fetch_domains(clients: &ClientsMap, account_id: String) -> BackendEvent {
    let Some(client) = get_client(clients, &account_id).await else {
        return not_connected_error(account_id, None, "Fetch domains");
    };

    match fetch_domains(&client).await {
        Ok(domains) => BackendEvent::DomainsLoaded {
            account_id,
            domains,
        },
        Err(err) => BackendEvent::Error {
            account_id,
            domain: None,
            context: "Fetch domains".to_owned(),
            message: format_desec_error(&err, None),
        },
    }
}

async fn handle_fetch_zone(
    clients: &ClientsMap,
    account_id: String,
    domain: String,
    minimum_ttl: u32,
) -> BackendEvent {
    let Some(client) = get_client(clients, &account_id).await else {
        let context = format!("Fetch {domain}");
        return not_connected_error(account_id, Some(domain), &context);
    };

    match fetch_rrsets(&client, &domain).await {
        Ok(rrsets) => BackendEvent::ZoneLoaded {
            account_id,
            domain,
            minimum_ttl,
            rrsets,
        },
        Err(err) => BackendEvent::Error {
            account_id,
            context: format!("Fetch {domain}"),
            domain: Some(domain),
            message: format_desec_error(&err, None),
        },
    }
}

async fn handle_apply_changes(
    clients: &ClientsMap,
    account_id: String,
    domain: String,
    minimum_ttl: u32,
    ops: Vec<DiffOp>,
) -> BackendEvent {
    let Some(client) = get_client(clients, &account_id).await else {
        let context = format!("Apply {domain}");
        return not_connected_error(account_id, Some(domain), &context);
    };

    let mut patches = Vec::with_capacity(ops.len());
    for op in &ops {
        match build_bulk_patch(op) {
            Ok(patch) => patches.push(patch),
            Err(message) => {
                return BackendEvent::Error {
                    account_id,
                    context: format!("Apply {domain}"),
                    domain: Some(domain),
                    message,
                };
            }
        }
    }

    if let Err(err) = client.rrsets(&domain).patch_bulk(&patches).await {
        return BackendEvent::Error {
            account_id,
            context: format!("Apply {domain}"),
            domain: Some(domain),
            message: format_desec_error(&err, Some(&ops)),
        };
    }

    let applied_count = ops.len();
    match fetch_rrsets(&client, &domain).await {
        Ok(rrsets) => BackendEvent::ChangesApplied {
            account_id,
            domain,
            minimum_ttl,
            applied_count,
            rrsets: Some(rrsets),
            warning: None,
        },
        Err(err) => BackendEvent::ChangesApplied {
            account_id,
            domain,
            minimum_ttl,
            applied_count,
            rrsets: None,
            warning: Some(format!(
                "Changes were applied to deSEC, but refreshing failed: {}",
                format_desec_error(&err, None)
            )),
        },
    }
}

fn build_bulk_patch(op: &DiffOp) -> Result<BulkPatch, String> {
    let key = op.key();
    let subname = Subname::new(&key.subname)
        .map_err(|err| format!("{} {}: {err}", key.display_subname(), key.rtype))?;
    let rtype = RecordType::from_str(&key.rtype)
        .map_err(|err| format!("{} {}: {err}", key.display_subname(), key.rtype))?;

    let patch = match op {
        DiffOp::Create { data, .. } => BulkPatch::new(subname, rtype)
            .ttl(data.ttl)
            .records(data.records.clone()),
        DiffOp::Update { new, .. } => BulkPatch::new(subname, rtype)
            .ttl(new.ttl)
            .records(new.records.clone()),
        DiffOp::Delete { .. } => BulkPatch::delete(subname, rtype),
    };
    Ok(patch)
}

fn not_connected_error(account_id: String, domain: Option<String>, context: &str) -> BackendEvent {
    BackendEvent::Error {
        account_id,
        domain,
        context: context.to_owned(),
        message: "Not connected. Configure an API token first.".to_owned(),
    }
}

fn token_to_info(t: &Token) -> TokenInfo {
    TokenInfo {
        id: t.id,
        name: t.name.clone(),
        created: t.created.format("%Y-%m-%d %H:%M UTC").to_string(),
        last_used: t
            .last_used
            .map(|dt| dt.format("%Y-%m-%d %H:%M UTC").to_string()),
        owner: t.owner.clone(),
        user_override: t.user_override.clone(),
        mfa: t.mfa,
        is_valid: t.is_valid,
        perm_create_domain: t.perm_create_domain,
        perm_delete_domain: t.perm_delete_domain,
        perm_manage_tokens: t.perm_manage_tokens,
        auto_policy: t.auto_policy,
        allowed_subnets: t.allowed_subnets.clone(),
        max_age_secs: t.max_age.map(|d| d.get().as_secs()),
        max_unused_secs: t.max_unused_period.map(|d| d.get().as_secs()),
    }
}

async fn handle_fetch_tokens(clients: &ClientsMap, account_id: String) -> BackendEvent {
    let Some(client) = get_client(clients, &account_id).await else {
        return BackendEvent::TokenError {
            account_id,
            token_id: None,
            context: "Fetch tokens".to_owned(),
            message: "Not connected. Configure an API token first.".to_owned(),
        };
    };

    match client.tokens().list().all().await {
        Ok(raw) => {
            let mut tokens: Vec<TokenInfo> = raw.iter().map(token_to_info).collect();
            tokens.sort_by(|a, b| {
                a.name
                    .to_ascii_lowercase()
                    .cmp(&b.name.to_ascii_lowercase())
                    .then_with(|| a.created.cmp(&b.created))
            });
            BackendEvent::TokensLoaded { account_id, tokens }
        }
        Err(err) if err.is_forbidden() => BackendEvent::TokensPermissionDenied { account_id },
        Err(err) => BackendEvent::TokenError {
            account_id,
            token_id: None,
            context: "Fetch tokens".to_owned(),
            message: format_desec_error(&err, None),
        },
    }
}

async fn handle_fetch_token_policies(
    clients: &ClientsMap,
    account_id: String,
    token_id: Uuid,
) -> BackendEvent {
    let Some(client) = get_client(clients, &account_id).await else {
        return BackendEvent::TokenError {
            account_id,
            token_id: Some(token_id),
            context: "Fetch policies".to_owned(),
            message: "Not connected.".to_owned(),
        };
    };

    match client.tokens().policies(token_id).list().await {
        Ok(raw) => {
            let policies = raw.iter().map(PolicyRule::from_api).collect();
            BackendEvent::TokenPoliciesLoaded {
                account_id,
                token_id,
                policies,
            }
        }
        Err(err) if err.is_forbidden() => BackendEvent::TokensPermissionDenied { account_id },
        Err(err) => BackendEvent::TokenError {
            account_id,
            token_id: Some(token_id),
            context: "Fetch policies".to_owned(),
            message: format_desec_error(&err, None),
        },
    }
}

async fn handle_create_token(
    clients: &ClientsMap,
    account_id: String,
    update: TokenUpdate,
    initial_policies: Vec<NewTokenPolicy>,
) -> BackendEvent {
    let Some(client) = get_client(clients, &account_id).await else {
        return BackendEvent::TokenError {
            account_id,
            token_id: None,
            context: "Create token".to_owned(),
            message: "Not connected.".to_owned(),
        };
    };

    let created = match client.tokens().create(&update).await {
        Ok(t) => t,
        Err(err) if err.is_forbidden() => {
            return BackendEvent::TokensPermissionDenied { account_id };
        }
        Err(err) => {
            return BackendEvent::TokenError {
                account_id,
                token_id: None,
                context: "Create token".to_owned(),
                message: format_desec_error(&err, None),
            };
        }
    };

    let secret = created.token.as_ref().map(|s| s.expose().to_owned());
    let token_info = token_to_info(&created);

    let mut warning = None;
    let policies_api = client.tokens().policies(created.id);
    for policy in &initial_policies {
        if let Err(err) = policies_api.create(policy).await {
            warning = Some(format!(
                "Token was created, but applying initial policies failed: {}",
                format_desec_error(&err, None)
            ));
            break;
        }
    }

    let policies = policies_api
        .list()
        .await
        .map(|list| list.iter().map(PolicyRule::from_api).collect())
        .unwrap_or_default();

    BackendEvent::TokenCreated {
        account_id,
        token: token_info,
        secret,
        policies,
        warning,
    }
}

async fn apply_policy_ops(
    client: &Client,
    token_id: Uuid,
    ops: &[PolicyApiOp],
) -> Result<(), DesecError> {
    let api = client.tokens().policies(token_id);
    for op in ops {
        match op {
            PolicyApiOp::Create(new_pol) => {
                api.create(new_pol).await?;
            }
            PolicyApiOp::Update { id, patch } => {
                api.patch(*id, patch).await?;
            }
            PolicyApiOp::Delete(id) => {
                api.delete(*id).await?;
            }
        }
    }
    Ok(())
}

async fn handle_save_token_and_policies(
    clients: &ClientsMap,
    account_id: String,
    token_id: Uuid,
    token_update: Option<TokenUpdate>,
    policy_ops: Vec<PolicyApiOp>,
    policies_first: bool,
) -> BackendEvent {
    let Some(client) = get_client(clients, &account_id).await else {
        return BackendEvent::TokenError {
            account_id,
            token_id: Some(token_id),
            context: "Save token".to_owned(),
            message: "Not connected.".to_owned(),
        };
    };

    if policies_first {
        if let Err(err) = apply_policy_ops(&client, token_id, &policy_ops).await {
            return BackendEvent::TokenError {
                account_id,
                token_id: Some(token_id),
                context: "Save policies".to_owned(),
                message: format_desec_error(&err, None),
            };
        }
        if let Some(update) = &token_update
            && let Err(err) = client.tokens().patch(token_id, update).await
        {
            return BackendEvent::TokenError {
                account_id,
                token_id: Some(token_id),
                context: "Save token".to_owned(),
                message: format_desec_error(&err, None),
            };
        }
    } else {
        if let Some(update) = &token_update
            && let Err(err) = client.tokens().patch(token_id, update).await
        {
            return BackendEvent::TokenError {
                account_id,
                token_id: Some(token_id),
                context: "Save token".to_owned(),
                message: format_desec_error(&err, None),
            };
        }
        if let Err(err) = apply_policy_ops(&client, token_id, &policy_ops).await {
            return BackendEvent::TokenError {
                account_id,
                token_id: Some(token_id),
                context: "Save policies".to_owned(),
                message: format_desec_error(&err, None),
            };
        }
    }

    let token = match client.tokens().get(token_id).await {
        Ok(t) => token_to_info(&t),
        Err(err) => {
            return BackendEvent::TokenError {
                account_id,
                token_id: Some(token_id),
                context: "Refresh token".to_owned(),
                message: format_desec_error(&err, None),
            };
        }
    };

    let policies = match client.tokens().policies(token_id).list().await {
        Ok(list) => list.iter().map(PolicyRule::from_api).collect(),
        Err(err) => {
            return BackendEvent::TokenError {
                account_id,
                token_id: Some(token_id),
                context: "Refresh policies".to_owned(),
                message: format_desec_error(&err, None),
            };
        }
    };

    BackendEvent::TokenSaved {
        account_id,
        token,
        policies,
    }
}

async fn handle_delete_token(
    clients: &ClientsMap,
    account_id: String,
    token_id: Uuid,
) -> BackendEvent {
    let Some(client) = get_client(clients, &account_id).await else {
        return BackendEvent::TokenError {
            account_id,
            token_id: Some(token_id),
            context: "Delete token".to_owned(),
            message: "Not connected.".to_owned(),
        };
    };

    match client.tokens().delete(token_id).await {
        Ok(()) => BackendEvent::TokenDeleted {
            account_id,
            token_id,
        },
        Err(err) => BackendEvent::TokenError {
            account_id,
            token_id: Some(token_id),
            context: "Delete token".to_owned(),
            message: format_desec_error(&err, None),
        },
    }
}

async fn fetch_domains(client: &Client) -> Result<Vec<DomainSummary>, DesecError> {
    let mut domains: Vec<DomainSummary> = client
        .domains()
        .list()
        .all()
        .await?
        .into_iter()
        .map(|d| DomainSummary {
            name: d.name,
            minimum_ttl: d.minimum_ttl,
        })
        .collect();
    domains.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(domains)
}

async fn fetch_rrsets(
    client: &Client,
    domain: &str,
) -> Result<BTreeMap<RrsetKey, RrsetData>, DesecError> {
    let raw: Vec<Rrset> = client.rrsets(domain).list().all().await?;
    let mut map = BTreeMap::new();
    for item in raw {
        let key = RrsetKey::new(item.subname.as_payload(), item.record_type.as_str());
        let data = RrsetData::new(item.ttl, item.records);
        map.insert(key, data);
    }
    Ok(map)
}

fn format_desec_error(err: &DesecError, ops: Option<&[DiffOp]>) -> String {
    if err.is_unauthorized() {
        return "Authentication failed (HTTP 401). Check your deSEC API token.".to_owned();
    }
    if err.is_forbidden() {
        return "Permission denied (HTTP 403). Your token may lack permission for this domain."
            .to_owned();
    }
    if let Some(status) = err.status()
        && status.is_server_error()
    {
        let reason = status.canonical_reason().unwrap_or("Server Error");
        return format!(
            "deSEC server temporarily unavailable (HTTP {} {reason}). Please try again shortly.",
            status.as_u16()
        );
    }

    // For failed bulk writes, deSEC returns a positional error array matching `ops` by index.
    if let (Some(api_err), Some(ops)) = (err.api_error(), ops)
        && let Some(items) = api_err.bulk_items()
    {
        let mut lines = Vec::new();
        for (idx, item) in items.iter().enumerate() {
            let msgs = item.messages();
            if !msgs.is_empty() {
                let target = ops
                    .get(idx)
                    .map(|op| {
                        format!(
                            "{} {} {}",
                            op.kind_label(),
                            op.key().display_subname(),
                            op.key().rtype
                        )
                    })
                    .unwrap_or_else(|| format!("Item #{idx}"));
                lines.push(format!("{target}: {}", msgs.join("; ")));
            }
        }
        if !lines.is_empty() {
            return lines.join("\n");
        }
    }

    if let Some(api_err) = err.api_error() {
        if let Some(detail) = api_err.detail()
            && !detail.is_empty()
        {
            return sanitize_error_text(detail);
        }
        let formatted = api_err.to_string();
        if !formatted.is_empty() {
            return sanitize_error_text(&formatted);
        }
    }

    if let Some(source) = err.source() {
        return sanitize_error_text(&format!("{err}: {source}"));
    }

    sanitize_error_text(&err.to_string())
}

// Strips raw HTML error pages, bidirectional override control characters, and caps length.
fn sanitize_error_text(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .filter(|&c| !matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}'))
        .collect();
    let trimmed = cleaned.trim();
    let lower = trimmed.to_ascii_lowercase();

    if lower.contains("<html") || lower.contains("<head") || lower.contains("<!doctype html") {
        if let Some(start) = lower.find("<title>")
            && let Some(end) = lower[start + 7..].find("</title>")
        {
            let title = trimmed[start + 7..start + 7 + end].trim();
            if !title.is_empty() {
                return truncate_error(&format!("Server error ({title}). Please try again."));
            }
        }
        return "Server returned an HTML error page. Please try again.".to_owned();
    }

    truncate_error(trimmed)
}

fn truncate_error(s: &str) -> String {
    const MAX_LEN: usize = 500;
    if s.len() <= MAX_LEN {
        return s.to_owned();
    }
    let mut end = MAX_LEN;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}…", &s[..end])
}
