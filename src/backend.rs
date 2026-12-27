use std::collections::{BTreeMap, HashMap};
use std::error::Error as StdError;
use std::str::FromStr;
use std::sync::Arc;
use std::sync::mpsc::{self, Receiver, Sender};
use std::thread;
use std::time::Duration;

use desec::api::rrsets::{BulkPatch, Rrset};
use desec::api::tokens::{Token, TokenUpdate};
use desec::{Client, Error as DesecError, RecordType, Subname};
use eframe::egui;
use serde::Deserialize;
use tokio::sync::RwLock;
use uuid::Uuid;

use crate::model::{
    AccountMeta, DiffOp, DomainDetails, DomainKeyInfo, DomainSummary, RrsetData, RrsetKey,
    RrsetMeta, Timestamp,
};
use crate::token::scrub_secret;
use crate::token_model::{PolicyApiOp, PolicyRule, TokenInfo};

macro_rules! ts {
    ($dt:expr) => {
        Timestamp {
            unix_secs: ($dt).timestamp(),
            formatted: ($dt).format("%Y-%m-%d %H:%M UTC").to_string(),
        }
    };
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub struct TotpDevice {
    pub id: String,
    #[serde(default)]
    pub name: String,
}

#[derive(Clone)]
struct SessionClient {
    client: Client,
    is_login_session: bool,
}

struct PendingMfa {
    client: Client,
    token_secret: String,
    email: String,
}

impl Drop for PendingMfa {
    fn drop(&mut self) {
        scrub_secret(&mut self.token_secret);
    }
}

type ClientsMap = Arc<RwLock<HashMap<String, SessionClient>>>;
type PendingMfaMap = Arc<RwLock<HashMap<String, PendingMfa>>>;

const TOTP_LIST_URL: &str = "https://desec.io/api/v1/auth/totp/";

fn totp_verify_url(device_id: &str) -> String {
    format!("https://desec.io/api/v1/auth/totp/{device_id}/verify/")
}

#[derive(Debug)]
pub enum BackendCommand {
    Login {
        account_id: String,
        email: String,
        password: String,
    },
    VerifyTotp {
        account_id: String,
        device_id: String,
        code: String,
    },
    CancelTotp {
        account_id: String,
    },
    Connect {
        account_id: String,
        token: String,
    },
    Disconnect {
        account_id: String,
    },
    Shutdown {
        done_tx: Sender<()>,
    },
    FetchDomains {
        account_id: String,
    },
    FetchDomainDetails {
        account_id: String,
        domain: String,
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
    TotpRequired {
        account_id: String,
        email: String,
        devices: Vec<TotpDevice>,
    },
    TotpError {
        account_id: String,
        message: String,
    },
    SessionExpired {
        account_id: String,
    },
    Connected {
        account_id: String,
        email: Option<String>,
        account_meta: Option<AccountMeta>,
        domains: Vec<DomainSummary>,
    },
    DomainsLoaded {
        account_id: String,
        domains: Vec<DomainSummary>,
    },
    DomainDetailsLoaded {
        account_id: String,
        details: DomainDetails,
    },
    DomainDetailsError {
        account_id: String,
        domain: String,
        message: String,
    },
    ZoneLoaded {
        account_id: String,
        domain: String,
        minimum_ttl: u32,
        rrsets: BTreeMap<RrsetKey, RrsetData>,
        meta: BTreeMap<RrsetKey, RrsetMeta>,
    },
    ChangesApplied {
        account_id: String,
        domain: String,
        minimum_ttl: u32,
        applied_count: usize,
        rrsets: Option<(BTreeMap<RrsetKey, RrsetData>, BTreeMap<RrsetKey, RrsetMeta>)>,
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

    pub fn shutdown_blocking(&self) {
        let (done_tx, done_rx) = mpsc::channel();
        if self.cmd_tx.send(BackendCommand::Shutdown { done_tx }).is_ok() {
            let _ = done_rx.recv_timeout(Duration::from_secs(3));
        }
    }
}

async fn worker_loop(
    cmd_rx: Receiver<BackendCommand>,
    event_tx: Sender<BackendEvent>,
    ctx: egui::Context,
) {
    let clients: ClientsMap = Arc::new(RwLock::new(HashMap::new()));
    let pending_mfa: PendingMfaMap = Arc::new(RwLock::new(HashMap::new()));

    while let Ok(cmd) = cmd_rx.recv() {
        match cmd {
            BackendCommand::Disconnect { account_id } => {
                let removed = clients.write().await.remove(&account_id);
                if let Some(session) = removed
                    && session.is_login_session
                {
                    tokio::spawn(async move {
                        let _ = tokio::time::timeout(
                            Duration::from_secs(3),
                            session.client.account().log_out(),
                        )
                        .await;
                    });
                }
                continue;
            }
            BackendCommand::CancelTotp { account_id } => {
                if let Some(pending) = pending_mfa.write().await.remove(&account_id) {
                    let client = pending.client.clone();
                    tokio::spawn(async move {
                        let _ = tokio::time::timeout(
                            Duration::from_secs(3),
                            client.account().log_out(),
                        )
                        .await;
                    });
                }
                continue;
            }
            BackendCommand::Shutdown { done_tx } => {
                let mut logout_clients: Vec<Client> = clients
                    .write()
                    .await
                    .drain()
                    .filter_map(|(_, s)| s.is_login_session.then_some(s.client))
                    .collect();
                for (_, pending) in pending_mfa.write().await.drain() {
                    logout_clients.push(pending.client.clone());
                }

                let mut handles = Vec::with_capacity(logout_clients.len());
                for client in logout_clients {
                    handles.push(tokio::spawn(async move {
                        let _ = tokio::time::timeout(
                            Duration::from_secs(2),
                            client.account().log_out(),
                        )
                        .await;
                    }));
                }
                for handle in handles {
                    let _ = handle.await;
                }
                let _ = done_tx.send(());
                break;
            }
            other => {
                let clients = Arc::clone(&clients);
                let pending_mfa = Arc::clone(&pending_mfa);
                let event_tx = event_tx.clone();
                let ctx = ctx.clone();

                tokio::spawn(async move {
                    let event = match other {
                        BackendCommand::Login {
                            account_id,
                            email,
                            mut password,
                        } => {
                            let ev = handle_login(
                                &clients,
                                &pending_mfa,
                                account_id,
                                email,
                                &mut password,
                            )
                            .await;
                            scrub_secret(&mut password);
                            ev
                        }
                        BackendCommand::VerifyTotp {
                            account_id,
                            device_id,
                            mut code,
                        } => {
                            let ev = handle_verify_totp(
                                &clients,
                                &pending_mfa,
                                account_id,
                                device_id,
                                &mut code,
                            )
                            .await;
                            scrub_secret(&mut code);
                            ev
                        }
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
                        BackendCommand::FetchDomainDetails { account_id, domain } => {
                            handle_fetch_domain_details(&clients, account_id, domain).await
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
                        } => {
                            handle_apply_changes(&clients, account_id, domain, minimum_ttl, ops)
                                .await
                        }
                        BackendCommand::FetchTokens { account_id } => {
                            handle_fetch_tokens(&clients, account_id).await
                        }
                        BackendCommand::FetchTokenPolicies {
                            account_id,
                            token_id,
                        } => handle_fetch_token_policies(&clients, account_id, token_id).await,
                        BackendCommand::CreateToken { account_id, update } => {
                            handle_create_token(&clients, account_id, update).await
                        }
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
                        BackendCommand::Disconnect { .. }
                        | BackendCommand::CancelTotp { .. }
                        | BackendCommand::Shutdown { .. } => unreachable!(),
                    };

                    let _ = event_tx.send(event);
                    ctx.request_repaint();
                });
            }
        }
    }
}

async fn get_session(clients: &ClientsMap, account_id: &str) -> Option<SessionClient> {
    clients.read().await.get(account_id).cloned()
}

async fn expire_session_if_login(
    clients: &ClientsMap,
    account_id: &str,
    session: &SessionClient,
) -> Option<BackendEvent> {
    if session.is_login_session {
        clients.write().await.remove(account_id);
        Some(BackendEvent::SessionExpired {
            account_id: account_id.to_owned(),
        })
    } else {
        None
    }
}

fn build_totp_http_client() -> Result<reqwest::Client, String> {
    reqwest::Client::builder()
        .timeout(Duration::from_secs(30))
        .build()
        .map_err(|e| format!("Failed to initialize HTTP client: {e}"))
}

async fn fetch_totp_devices(token_secret: &str) -> Result<Vec<TotpDevice>, String> {
    let http = build_totp_http_client()?;
    let resp = http
        .get(TOTP_LIST_URL)
        .header(reqwest::header::ACCEPT, "application/json")
        .header(reqwest::header::AUTHORIZATION, format!("Token {token_secret}"))
        .send()
        .await
        .map_err(|e| format!("Failed to query 2FA devices: {e}"))?;

    if !resp.status().is_success() {
        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        return Err(extract_error_detail(
            &body,
            &format!("Failed to query 2FA devices (HTTP {status})."),
        ));
    }

    resp.json::<Vec<TotpDevice>>()
        .await
        .map_err(|e| format!("Failed to parse 2FA devices response: {e}"))
}

fn extract_error_detail(body: &str, fallback: &str) -> String {
    if let Ok(val) = serde_json::from_str::<serde_json::Value>(body)
        && let Some(detail) = val.get("detail").and_then(|v| v.as_str())
    {
        let trimmed = detail.trim();
        if !trimmed.is_empty() {
            return sanitize_error_text(trimmed);
        }
    }
    fallback.to_owned()
}

async fn handle_login(
    clients: &ClientsMap,
    pending_mfa: &PendingMfaMap,
    account_id: String,
    email: String,
    password: &mut String,
) -> BackendEvent {
    let trimmed_email = email.trim().to_owned();
    let anon = match Client::builder().timeout(Duration::from_secs(30)).build() {
        Ok(c) => c,
        Err(err) => {
            scrub_secret(password);
            return BackendEvent::Error {
                account_id,
                domain: None,
                context: "Login".to_owned(),
                message: err.to_string(),
            };
        }
    };

    let login_res = anon
        .account()
        .log_in(&trimmed_email, &desec::Secret::new(password.as_str()))
        .await;
    scrub_secret(password);

    let login = match login_res {
        Ok(t) => t,
        Err(err) => {
            let message = if err.is_unauthorized() {
                "Invalid email or password.".to_owned()
            } else {
                format_desec_error(&err, None)
            };
            return BackendEvent::Error {
                account_id,
                domain: None,
                context: "Login".to_owned(),
                message,
            };
        }
    };

    let Some(mut token_secret) = login.token.as_ref().map(|s| s.expose().to_owned()) else {
        return BackendEvent::Error {
            account_id,
            domain: None,
            context: "Login".to_owned(),
            message: "Login response did not contain a session token.".to_owned(),
        };
    };

    let authed = anon.with_token(token_secret.as_str());

    match fetch_domains(&authed).await {
        Ok(domains) => {
            let account_meta = fetch_account_meta(&authed).await;
            scrub_secret(&mut token_secret);
            clients.write().await.insert(
                account_id.clone(),
                SessionClient {
                    client: authed,
                    is_login_session: true,
                },
            );
            BackendEvent::Connected {
                account_id,
                email: Some(trimmed_email),
                account_meta,
                domains,
            }
        }
        Err(err) if err.is_forbidden() && login.mfa == Some(false) => {
            match fetch_totp_devices(&token_secret).await {
                Ok(devices) if !devices.is_empty() => {
                    pending_mfa.write().await.insert(
                        account_id.clone(),
                        PendingMfa {
                            client: authed,
                            token_secret,
                            email: trimmed_email.clone(),
                        },
                    );
                    BackendEvent::TotpRequired {
                        account_id,
                        email: trimmed_email,
                        devices,
                    }
                }
                Ok(_) => {
                    let _ = authed.account().log_out().await;
                    scrub_secret(&mut token_secret);
                    BackendEvent::Error {
                        account_id,
                        domain: None,
                        context: "Login".to_owned(),
                        message: "Two-factor authentication is required, but no TOTP device was found. Use an API token instead.".to_owned(),
                    }
                }
                Err(msg) => {
                    let _ = authed.account().log_out().await;
                    scrub_secret(&mut token_secret);
                    BackendEvent::Error {
                        account_id,
                        domain: None,
                        context: "Login".to_owned(),
                        message: msg,
                    }
                }
            }
        }
        Err(err) => {
            let _ = authed.account().log_out().await;
            scrub_secret(&mut token_secret);
            BackendEvent::Error {
                account_id,
                domain: None,
                context: "Login".to_owned(),
                message: format_desec_error(&err, None),
            }
        }
    }
}

async fn handle_verify_totp(
    clients: &ClientsMap,
    pending_mfa: &PendingMfaMap,
    account_id: String,
    device_id: String,
    code: &mut String,
) -> BackendEvent {
    let trimmed_code = code.trim().to_owned();
    scrub_secret(code);

    let (client, mut token_secret, email) = {
        let guard = pending_mfa.read().await;
        let Some(pending) = guard.get(&account_id) else {
            return BackendEvent::TotpError {
                account_id,
                message: "Login session is no longer available. Please sign in again.".to_owned(),
            };
        };
        (
            pending.client.clone(),
            pending.token_secret.clone(),
            pending.email.clone(),
        )
    };

    let http = match build_totp_http_client() {
        Ok(c) => c,
        Err(message) => {
            scrub_secret(&mut token_secret);
            return BackendEvent::TotpError {
                account_id,
                message,
            };
        }
    };

    let mut body = serde_json::json!({ "code": trimmed_code });
    let resp = http
        .post(totp_verify_url(&device_id))
        .header(reqwest::header::ACCEPT, "application/json")
        .header(
            reqwest::header::AUTHORIZATION,
            format!("Token {token_secret}"),
        )
        .json(&body)
        .send()
        .await;
    if let Some(obj) = body.as_object_mut()
        && let Some(serde_json::Value::String(s)) = obj.get_mut("code")
    {
        scrub_secret(s);
    }
    scrub_secret(&mut token_secret);

    let resp = match resp {
        Ok(r) => r,
        Err(e) => {
            return BackendEvent::TotpError {
                account_id,
                message: format!("Verification request failed: {e}"),
            };
        }
    };

    if !resp.status().is_success() {
        let text = resp.text().await.unwrap_or_default();
        let message = extract_error_detail(&text, "Invalid verification code.");
        return BackendEvent::TotpError {
            account_id,
            message,
        };
    }

    match fetch_domains(&client).await {
        Ok(domains) => {
            let account_meta = fetch_account_meta(&client).await;
            pending_mfa.write().await.remove(&account_id);
            clients.write().await.insert(
                account_id.clone(),
                SessionClient {
                    client,
                    is_login_session: true,
                },
            );
            BackendEvent::Connected {
                account_id,
                email: Some(email),
                account_meta,
                domains,
            }
        }
        Err(err) => BackendEvent::TotpError {
            account_id,
            message: format_desec_error(&err, None),
        },
    }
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
            let acc = new_client.account().get().await.ok();
            let email = acc.as_ref().map(|a| a.email.clone());
            let account_meta = acc.map(|a| AccountMeta {
                created: ts!(a.created),
                limit_domains: a.limit_domains,
                domains_under_management: a.domains_under_management,
            });
            clients.write().await.insert(
                account_id.clone(),
                SessionClient {
                    client: new_client,
                    is_login_session: false,
                },
            );
            BackendEvent::Connected {
                account_id,
                email,
                account_meta,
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
    let Some(session) = get_session(clients, &account_id).await else {
        return not_connected_error(account_id, None, "Fetch domains");
    };

    match fetch_domains(&session.client).await {
        Ok(domains) => BackendEvent::DomainsLoaded {
            account_id,
            domains,
        },
        Err(err) => {
            if err.is_unauthorized()
                && let Some(ev) = expire_session_if_login(clients, &account_id, &session).await
            {
                return ev;
            }
            BackendEvent::Error {
                account_id,
                domain: None,
                context: "Fetch domains".to_owned(),
                message: format_desec_error(&err, None),
            }
        }
    }
}

async fn handle_fetch_domain_details(
    clients: &ClientsMap,
    account_id: String,
    domain: String,
) -> BackendEvent {
    let Some(session) = get_session(clients, &account_id).await else {
        return BackendEvent::DomainDetailsError {
            account_id,
            domain,
            message: "Not connected.".to_owned(),
        };
    };

    match session.client.domains().get(&domain).await {
        Ok(d) => {
            let details = DomainDetails {
                name: d.name,
                minimum_ttl: d.minimum_ttl,
                created: ts!(d.created),
                published: d.published.map(|dt| ts!(dt)),
                touched: d.touched.map(|dt| ts!(dt)),
                keys: d
                    .keys
                    .into_iter()
                    .map(|k| DomainKeyInfo {
                        dnskey: k.dnskey,
                        ds: k.ds,
                        managed: k.managed,
                    })
                    .collect(),
            };
            BackendEvent::DomainDetailsLoaded {
                account_id,
                details,
            }
        }
        Err(err) => {
            if err.is_unauthorized()
                && let Some(ev) = expire_session_if_login(clients, &account_id, &session).await
            {
                return ev;
            }
            BackendEvent::DomainDetailsError {
                account_id,
                domain,
                message: format_desec_error(&err, None),
            }
        }
    }
}

async fn handle_fetch_zone(
    clients: &ClientsMap,
    account_id: String,
    domain: String,
    minimum_ttl: u32,
) -> BackendEvent {
    let Some(session) = get_session(clients, &account_id).await else {
        let context = format!("Fetch {domain}");
        return not_connected_error(account_id, Some(domain), &context);
    };

    match fetch_rrsets(&session.client, &domain).await {
        Ok((rrsets, meta)) => BackendEvent::ZoneLoaded {
            account_id,
            domain,
            minimum_ttl,
            rrsets,
            meta,
        },
        Err(err) => {
            if err.is_unauthorized()
                && let Some(ev) = expire_session_if_login(clients, &account_id, &session).await
            {
                return ev;
            }
            BackendEvent::Error {
                account_id,
                context: format!("Fetch {domain}"),
                domain: Some(domain),
                message: format_desec_error(&err, None),
            }
        }
    }
}

async fn handle_apply_changes(
    clients: &ClientsMap,
    account_id: String,
    domain: String,
    minimum_ttl: u32,
    ops: Vec<DiffOp>,
) -> BackendEvent {
    let Some(session) = get_session(clients, &account_id).await else {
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

    if let Err(err) = session.client.rrsets(&domain).patch_bulk(&patches).await {
        if err.is_unauthorized()
            && let Some(ev) = expire_session_if_login(clients, &account_id, &session).await
        {
            return ev;
        }
        return BackendEvent::Error {
            account_id,
            context: format!("Apply {domain}"),
            domain: Some(domain),
            message: format_desec_error(&err, Some(&ops)),
        };
    }

    let applied_count = ops.len();
    match fetch_rrsets(&session.client, &domain).await {
        Ok((rrsets, meta)) => BackendEvent::ChangesApplied {
            account_id,
            domain,
            minimum_ttl,
            applied_count,
            rrsets: Some((rrsets, meta)),
            warning: None,
        },
        Err(err) => {
            if err.is_unauthorized()
                && let Some(ev) = expire_session_if_login(clients, &account_id, &session).await
            {
                return ev;
            }
            BackendEvent::ChangesApplied {
                account_id,
                domain,
                minimum_ttl,
                applied_count,
                rrsets: None,
                warning: Some(format!(
                    "Changes were applied to deSEC, but refreshing failed: {}",
                    format_desec_error(&err, None)
                )),
            }
        }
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

fn token_err(
    account_id: String,
    token_id: Option<Uuid>,
    context: &str,
    message: String,
) -> BackendEvent {
    BackendEvent::TokenError {
        account_id,
        token_id,
        context: context.to_owned(),
        message,
    }
}

async fn handle_fetch_tokens(clients: &ClientsMap, account_id: String) -> BackendEvent {
    let Some(session) = get_session(clients, &account_id).await else {
        return BackendEvent::TokenError {
            account_id,
            token_id: None,
            context: "Fetch tokens".to_owned(),
            message: "Not connected. Configure an API token first.".to_owned(),
        };
    };

    match session.client.tokens().list().all().await {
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
        Err(err) if err.is_unauthorized() => {
            if let Some(ev) = expire_session_if_login(clients, &account_id, &session).await {
                return ev;
            }
            BackendEvent::TokenError {
                account_id,
                token_id: None,
                context: "Fetch tokens".to_owned(),
                message: format_desec_error(&err, None),
            }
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
    let Some(session) = get_session(clients, &account_id).await else {
        return BackendEvent::TokenError {
            account_id,
            token_id: Some(token_id),
            context: "Fetch policies".to_owned(),
            message: "Not connected.".to_owned(),
        };
    };

    match session.client.tokens().policies(token_id).list().await {
        Ok(raw) => {
            let policies = raw.iter().map(PolicyRule::from_api).collect();
            BackendEvent::TokenPoliciesLoaded {
                account_id,
                token_id,
                policies,
            }
        }
        Err(err) if err.is_unauthorized() => {
            if let Some(ev) = expire_session_if_login(clients, &account_id, &session).await {
                return ev;
            }
            BackendEvent::TokenError {
                account_id,
                token_id: Some(token_id),
                context: "Fetch policies".to_owned(),
                message: format_desec_error(&err, None),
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
) -> BackendEvent {
    let Some(session) = get_session(clients, &account_id).await else {
        return token_err(
            account_id,
            None,
            "Create token",
            "Not connected.".to_owned(),
        );
    };

    let created = match session.client.tokens().create(&update).await {
        Ok(t) => t,
        Err(err) if err.is_unauthorized() => {
            if let Some(ev) = expire_session_if_login(clients, &account_id, &session).await {
                return ev;
            }
            return token_err(
                account_id,
                None,
                "Create token",
                format_desec_error(&err, None),
            );
        }
        Err(err) if err.is_forbidden() => {
            return BackendEvent::TokensPermissionDenied { account_id };
        }
        Err(err) => {
            return token_err(
                account_id,
                None,
                "Create token",
                format_desec_error(&err, None),
            );
        }
    };

    let secret = created.token.as_ref().map(|s| s.expose().to_owned());
    let token_info = token_to_info(&created);
    let policies = session
        .client
        .tokens()
        .policies(created.id)
        .list()
        .await
        .map(|list| list.iter().map(PolicyRule::from_api).collect())
        .unwrap_or_default();

    BackendEvent::TokenCreated {
        account_id,
        token: token_info,
        secret,
        policies,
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
    let Some(session) = get_session(clients, &account_id).await else {
        return token_err(
            account_id,
            Some(token_id),
            "Save token",
            "Not connected.".to_owned(),
        );
    };

    let apply_token = async {
        if let Some(update) = &token_update {
            session
                .client
                .tokens()
                .patch(token_id, update)
                .await
                .map(|_| ())
        } else {
            Ok(())
        }
    };

    let write_res: Result<(), (&str, DesecError)> = if policies_first {
        match apply_policy_ops(&session.client, token_id, &policy_ops).await {
            Ok(()) => apply_token.await.map_err(|e| ("Save token", e)),
            Err(e) => Err(("Save policies", e)),
        }
    } else {
        match apply_token.await {
            Ok(()) => apply_policy_ops(&session.client, token_id, &policy_ops)
                .await
                .map_err(|e| ("Save policies", e)),
            Err(e) => Err(("Save token", e)),
        }
    };

    if let Err((ctx, err)) = write_res {
        if err.is_unauthorized()
            && let Some(ev) = expire_session_if_login(clients, &account_id, &session).await
        {
            return ev;
        }
        return token_err(
            account_id,
            Some(token_id),
            ctx,
            format_desec_error(&err, None),
        );
    }

    let token = match session.client.tokens().get(token_id).await {
        Ok(t) => token_to_info(&t),
        Err(err) => {
            if err.is_unauthorized()
                && let Some(ev) = expire_session_if_login(clients, &account_id, &session).await
            {
                return ev;
            }
            return token_err(
                account_id,
                Some(token_id),
                "Refresh token",
                format_desec_error(&err, None),
            );
        }
    };

    let policies = match session.client.tokens().policies(token_id).list().await {
        Ok(list) => list.iter().map(PolicyRule::from_api).collect(),
        Err(err) => {
            if err.is_unauthorized()
                && let Some(ev) = expire_session_if_login(clients, &account_id, &session).await
            {
                return ev;
            }
            return token_err(
                account_id,
                Some(token_id),
                "Refresh policies",
                format_desec_error(&err, None),
            );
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
    let Some(session) = get_session(clients, &account_id).await else {
        return token_err(
            account_id,
            Some(token_id),
            "Delete token",
            "Not connected.".to_owned(),
        );
    };

    match session.client.tokens().delete(token_id).await {
        Ok(()) => BackendEvent::TokenDeleted {
            account_id,
            token_id,
        },
        Err(err) if err.is_unauthorized() => {
            if let Some(ev) = expire_session_if_login(clients, &account_id, &session).await {
                return ev;
            }
            token_err(
                account_id,
                Some(token_id),
                "Delete token",
                format_desec_error(&err, None),
            )
        }
        Err(err) => token_err(
            account_id,
            Some(token_id),
            "Delete token",
            format_desec_error(&err, None),
        ),
    }
}

async fn fetch_account_meta(client: &Client) -> Option<AccountMeta> {
    client.account().get().await.ok().map(|a| AccountMeta {
        created: ts!(a.created),
        limit_domains: a.limit_domains,
        domains_under_management: a.domains_under_management,
    })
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
            created: Some(ts!(d.created)),
            published: d.published.map(|dt| ts!(dt)),
            touched: d.touched.map(|dt| ts!(dt)),
        })
        .collect();
    domains.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(domains)
}

type FetchedZone = (BTreeMap<RrsetKey, RrsetData>, BTreeMap<RrsetKey, RrsetMeta>);

async fn fetch_rrsets(client: &Client, domain: &str) -> Result<FetchedZone, DesecError> {
    let raw: Vec<Rrset> = client.rrsets(domain).list().all().await?;
    let mut map = BTreeMap::new();
    let mut meta = BTreeMap::new();
    for item in raw {
        let key = RrsetKey::new(item.subname.as_payload(), item.record_type.as_str());
        let data = RrsetData::new(item.ttl, item.records);
        let item_meta = RrsetMeta {
            name: item.name,
            created: ts!(item.created),
            touched: item.touched.map(|dt| ts!(dt)),
        };
        map.insert(key.clone(), data);
        meta.insert(key, item_meta);
    }
    Ok((map, meta))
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn totp_device_deserializes_with_and_without_name() {
        let with_name: TotpDevice =
            serde_json::from_str(r#"{"id":"abc-123","name":"My Phone"}"#).unwrap();
        assert_eq!(with_name.id, "abc-123");
        assert_eq!(with_name.name, "My Phone");

        let without_name: TotpDevice = serde_json::from_str(r#"{"id":"xyz-456"}"#).unwrap();
        assert_eq!(without_name.id, "xyz-456");
        assert_eq!(without_name.name, "");
    }
}
