//! The shape of `realm.apply` arguments (contract §6.5), parsed strictly: unknown fields,
//! `null` where a value is required, and over-long lists are refused with the codes of
//! contract §6.3.
use nbm_store::limits::Limits;
use nbm_types::{ClientId, Host, Label, RealmSlug, RedirectUri, RoleName, RouteId};
use serde::de::{self, Deserializer, IgnoredAny, SeqAccess, Visitor};
use serde::Deserialize;
use serde_json::Value;
use std::fmt;
use std::marker::PhantomData;

impl<T, const N: usize> Default for Capped<T, N> {
    fn default() -> Self {
        Self(Vec::new())
    }
}

/// A list of at most `N` entries. One more is refused with `cap_exceeded` (the schema's
/// `maxItems`), naming the cap and the count.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Capped<T, const N: usize>(pub Vec<T>);

impl<'de, T: Deserialize<'de>, const N: usize> Deserialize<'de> for Capped<T, N> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V<T, const N: usize>(PhantomData<T>);
        impl<'de, T: Deserialize<'de>, const N: usize> Visitor<'de> for V<T, N> {
            type Value = Capped<T, N>;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "a list of at most {N} entries")
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let mut out = Vec::new();
                while out.len() < N {
                    match seq.next_element()? {
                        Some(x) => out.push(x),
                        None => return Ok(Capped(out)),
                    }
                }
                let mut count = N;
                while seq.next_element::<IgnoredAny>()?.is_some() {
                    count = count.saturating_add(1);
                }
                if count == N {
                    return Ok(Capped(out));
                }
                Err(de::Error::custom(format!(
                    "cap_exceeded: This list has {count} entries; the cap is {N}."
                )))
            }
        }
        d.deserialize_seq(V::<T, N>(PhantomData))
    }
}

/// For an optional member: absent is `None`, but an explicit `null` is refused like any
/// other value of the wrong type.
pub fn present<'de, D: Deserializer<'de>, T: Deserialize<'de>>(
    d: D,
) -> Result<Option<T>, D::Error> {
    T::deserialize(d).map(Some)
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApplyArgs {
    pub realm: RealmSlug,
    pub expected_revision: u64,
    pub spec: SpecArgs,
    #[serde(default, deserialize_with = "present")]
    pub mint_for: Option<Label>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SpecArgs {
    pub auth_host: Host,
    pub display_name: String,
    #[serde(default, deserialize_with = "present")]
    pub session: Option<SessionArgs>,
    /// Parsed by `Brand::from_value` so its errors point at the exact member.
    #[serde(default, deserialize_with = "present")]
    pub brand: Option<Value>,
    #[serde(default)]
    pub roles: Capped<RoleName, 64>,
    #[serde(default)]
    pub clients: Capped<ClientArgs, 32>,
    #[serde(default)]
    pub remove_clients: Vec<ClientId>,
    #[serde(default)]
    pub retire_roles: Vec<RoleName>,
    #[serde(default, deserialize_with = "present")]
    pub limits: Option<Limits>,
}

#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionArgs {
    pub idle_seconds: u64,
    pub absolute_seconds: u64,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClientArgs {
    pub label: Label,
    pub redirect_uris: Capped<RedirectUri, 16>,
    pub post_logout_redirect_uris: Capped<RedirectUri, 16>,
    pub allowed_roles: Vec<RoleName>,
    pub gate_routes: Capped<RouteArgs, 256>,
    #[serde(default, deserialize_with = "present")]
    pub enrolment: Option<EnrolmentArgs>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnrolmentArgs {
    pub roles: Capped<RoleName, 16>,
    #[serde(default = "default_name_hint")]
    pub name_hint: bool,
}

fn default_name_hint() -> bool {
    true
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RouteArgs {
    pub host: Host,
    pub route_id: RouteId,
    pub roles: Vec<RoleName>,
}
