//! RFC 104 D5: resolve a page of audit rows' actors and targets to the
//! names beside their identifiers, in one lookup per page rather than
//! one per row.

use crate::db::Database;
use crate::errors::StoreResult;
use crate::models::AuditLogRow;
use crate::registry::{self, TargetKind};
use std::collections::HashMap;
use sui_id_shared::ids::{ClientId, FederationProviderId, UserId};

/// A target's resolved name, and whether the thing it names is gone.
pub struct TargetName {
    pub name: String,
    pub deleted: bool,
}

/// One lookup per entity kind actually present on the page — never one
/// query per row. An actor is always a real account id (never the
/// ambiguous shape a target can have), so every present actor is
/// offered to the account lookup unconditionally. A target is offered
/// only when `registry::target_is_nameable` allows it for *that row's*
/// action and note — `auth.login.failure`'s own two writers (D5's
/// `TargetKind::AccountOrTyped`) are told apart by whether the row's
/// note carries a `count=` attribute: only L02's sealed path (a matched
/// account, wrong password) does, so only those rows are offered to
/// the account lookup here.
///
/// This decides which ids are worth a query at all; whether the result
/// is then *used* for a given row is a second, per-row decision at the
/// page (`crate::http::handlers::admin::resolved_target_name`) — the
/// same `target_is_nameable` call, so the two can never disagree.
pub async fn resolve_target_names(
    db: &Database,
    rows: &[AuditLogRow],
) -> StoreResult<HashMap<String, TargetName>> {
    let mut account_ids: Vec<UserId> = Vec::new();
    let mut app_ids: Vec<ClientId> = Vec::new();
    let mut provider_ids: Vec<FederationProviderId> = Vec::new();

    for row in rows {
        if let Some(actor) = row.actor {
            account_ids.push(actor);
        }
        let Some(target) = row.target.as_deref() else {
            continue;
        };
        if !registry::target_is_nameable(&row.action, row.note.as_deref()) {
            continue;
        }
        let Some(meaning) = registry::event_meaning(&row.action) else {
            continue;
        };
        match meaning.target {
            TargetKind::Account | TargetKind::AccountOrTyped => {
                if let Ok(id) = target.parse() {
                    account_ids.push(id);
                }
            }
            TargetKind::App => {
                if let Ok(id) = target.parse() {
                    app_ids.push(id);
                }
            }
            TargetKind::Provider => {
                if let Ok(id) = target.parse() {
                    provider_ids.push(id);
                }
            }
            TargetKind::SigningKey | TargetKind::Other | TargetKind::None => {}
        }
    }

    let mut names: HashMap<String, TargetName> = HashMap::new();

    let accounts = crate::repos::users::resolve_account_names(db, &account_ids).await?;
    for (id, (username, deleted)) in accounts {
        names.insert(
            id.to_string(),
            TargetName {
                name: username,
                deleted,
            },
        );
    }

    if !app_ids.is_empty() {
        let clients = crate::repos::clients::list(db).await?;
        for client in clients {
            if app_ids.contains(&client.id) {
                names.insert(
                    client.id.to_string(),
                    TargetName {
                        name: client.name,
                        deleted: client.is_deleted,
                    },
                );
            }
        }
    }

    if !provider_ids.is_empty() {
        let providers = crate::repos::federation_provider::list(db).await?;
        for provider in providers {
            if provider_ids.contains(&provider.id) {
                names.insert(
                    provider.id.to_string(),
                    TargetName {
                        name: provider.display_name,
                        deleted: false,
                    },
                );
            }
        }
    }

    Ok(names)
}

#[cfg(test)]
mod tests;
