//! Shared types: ids, names, errors, canonical JSON, the text rule and the brand.
#![forbid(unsafe_code)]

#[cfg(all(feature = "test-hooks", not(debug_assertions)))]
compile_error!("test-hooks is for debug builds only");

#[macro_use]
mod newtype;

pub mod brand;
pub mod canonical;
pub mod clock;
pub mod error;
pub mod fault;
pub mod fsutil;
pub mod ids;
pub mod logtext;
pub mod names;
pub mod paths;
pub mod text;
pub mod uri;

pub use brand::{
    Brand, BrandText, Font, HexColor, ImageRef, LangTag, Logo, Palette, Radius, Sha256Hex,
    TextSlots,
};
pub use canonical::canonical_json;
#[cfg(feature = "test-hooks")]
pub use clock::OffsetClock;
pub use clock::{Clock, SystemClock};
pub use error::{pointer_push, ErrorCode, NbmError, Warning, WarningCode};
pub use ids::{ClientId, Drawn, InviteId, RealmId, Ulid, UserId};
pub use names::{Host, Label, RealmSlug, RoleName, RouteId};
pub use text::{shown_text, text_rule};
pub use uri::RedirectUri;
