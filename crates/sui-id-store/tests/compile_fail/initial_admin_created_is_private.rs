// RFC 156 D1: "It takes a value only `create_initial_admin` returns (a new
// `InitialAdminCreated` type with a private constructor), so no other path
// can open the window." `InitialAdminCreated::new` is `pub(crate)` in
// `sui-id-store`, so code outside the crate — `sui-id-core`, the HTTP
// layer, or anything else — cannot construct one by hand: the only path to
// one is `complete_initial_setup` (S10), inside its own transaction. This
// fixture names the constructor from outside the crate.

use sui_id_store::commands::InitialAdminCreated;

fn attempt() -> InitialAdminCreated {
    InitialAdminCreated::new()
}

fn main() {}
