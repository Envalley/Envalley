//! Only operator-prepared connections can supply observations.
mod collector;
mod engine;
mod observation;
mod profile;
mod selection;
mod view;

pub(crate) use selection::Selection;
pub(crate) use view::{SelectionResult, SiteList};

pub(crate) use collector::{Collector, Fleet};

pub(crate) use profile::{Profile, valid_profile};

#[cfg(test)]
mod tests;

// An omitted field is distinct from an explicit null.
fn present<'de, D: serde::Deserializer<'de>, T: serde::Deserialize<'de>>(
    d: D,
) -> Result<Option<T>, D::Error> {
    T::deserialize(d).map(Some)
}

// Derived structs accept positional arrays too. Nested provider and
// selection objects must be maps, retaining duplicate-field detection.
fn object<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: serde::Deserializer<'de>,
    T: serde::Deserialize<'de>,
{
    use serde::de::{MapAccess, Visitor, value::MapAccessDeserializer};
    struct Object<T>(std::marker::PhantomData<T>);
    impl<'de, T: serde::Deserialize<'de>> Visitor<'de> for Object<T> {
        type Value = T;
        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("a JSON object")
        }
        fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<T, A::Error> {
            T::deserialize(MapAccessDeserializer::new(map))
        }
    }
    deserializer.deserialize_map(Object(std::marker::PhantomData))
}
