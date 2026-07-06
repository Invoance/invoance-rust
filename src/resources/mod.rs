//! Resource handles reachable from [`InvoanceClient`](crate::InvoanceClient).

pub mod attestations;
pub mod audit;
pub mod documents;
pub mod events;
pub mod traces;

pub use attestations::AttestationsResource;
pub use audit::{content_idempotency_key, AuditResource};
pub use documents::DocumentsResource;
pub use events::EventsResource;
pub use traces::TracesResource;
