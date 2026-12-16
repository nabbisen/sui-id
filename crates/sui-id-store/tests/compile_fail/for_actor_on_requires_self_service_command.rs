// RFC 155 D2/Q2 (the architect's stop-report answer, 2026-12-15, §3): the
// store, not a caller's choice, decides whether a command is exempt from
// the console door when its subject equals its actor. `for_actor_on` —
// bounded `impl<C: SelfServiceCommand> AuthorizedCommandContext<C>` — is
// the one constructor that can assert `subject`, and it exists only for
// a command the macro declared `actor: self_service;`. `U01` ("admin
// create user") is not declared that way: its subject is always the
// newly created row, never the acting administrator, so it is always
// checked. A caller cannot construct a self-service-shaped context for
// it by calling `for_actor_on` anyway — not by convention, by a compile
// error naming the missing bound, the same proof
// `admin_command_forbidden_cannot_use_system_actor.rs` already gives for
// `for_system_actor`/`SystemPrincipalPermitted`.

use sui_id_shared::ids::UserId;
use sui_id_store::commands::U01;
use sui_id_store::registry::AuthorizedCommandContext;

fn attempt() {
    let _ = AuthorizedCommandContext::<U01>::for_actor_on(UserId::new(), UserId::new(), None);
}

fn main() {}
