use crate::EventId;

/// Audit record for a manual replay.
///
/// The `actor` is mandatory: every replay must be attributable to a person.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplayAudit {
    pub event_id: EventId,
    pub actor: String,
    pub requested_at_ms: i64,
}

impl ReplayAudit {
    /// Build an audit record. An empty actor is rejected.
    pub fn new(
        event_id: EventId,
        actor: impl Into<String>,
        requested_at_ms: i64,
    ) -> Result<Self, EmptyActor> {
        let actor = actor.into();
        if actor.trim().is_empty() {
            return Err(EmptyActor);
        }
        Ok(Self {
            event_id,
            actor,
            requested_at_ms,
        })
    }
}

/// Returned when a replay is attempted without an actor.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("replay actor is required")]
pub struct EmptyActor;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requires_actor() {
        let event_id = EventId::new();
        assert_eq!(ReplayAudit::new(event_id.clone(), "  ", 0), Err(EmptyActor));
        let audit = ReplayAudit::new(event_id, "admin@example.com", 123).unwrap();
        assert_eq!(audit.actor, "admin@example.com");
    }
}
