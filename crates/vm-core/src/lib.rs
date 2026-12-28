//! Core domain models, OS hardware profiles, configuration validation,
//! SQLite metadata store, and modular hypervisor backend interfaces.

pub mod backend;
pub mod error;
pub mod model;
pub mod profiles;
pub mod store;
pub mod validation;

pub use backend::{BackendCapabilities, BackendKind, HostResourceSnapshot};
pub use error::CoreError;
pub use model::*;
pub use profiles::{all_guest_profiles, build_vm_from_profile, get_guest_profile, GuestOsProfile};
pub use store::MetadataStore;
pub use validation::{validate_vm_config, ValidationReport};
