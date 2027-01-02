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
