//! Only operator-prepared connections can supply observations.
mod engine;
mod profile;

pub(crate) use profile::{Profile, valid_profile};

#[cfg(test)]
mod tests;
