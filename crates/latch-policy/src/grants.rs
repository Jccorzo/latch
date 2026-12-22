//! Temporary allow rules, created when the user answers with
//! `APPROVE_PATTERN` on the phone. They live in memory only.
//!
//! The caller passes the time in, as Unix milliseconds.

use latch_proto::decision::{GrantScope, PatternGrant};
use latch_proto::event::RiskLevel;

use crate::pattern::{CommandPattern, PatternError};
use crate::policy::Context;

/// Longest life of a grant. A longer request is shortened to this.
pub const MAX_TTL_SECONDS: u32 = latch_proto::decision::MAX_GRANT_TTL_SECONDS;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum GrantError {
    #[error("the pattern cannot be used: {0}")]
    Pattern(#[from] PatternError),
    #[error("the grant has no lifetime")]
    NoLifetime,
    #[error("the repository is not known, so the grant cannot be limited to it")]
    NoRepository,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Holder {
    Session {
        harness: String,
        session_id: String,
    },
    Repository(String),
    /// The working tree whose top directory this is. [`Context`] names one
    /// directory for the repository, the one that holds `.git`, and in a
    /// linked working tree that is the working tree itself: so today the
    /// two scopes are held by the same directory.
    Worktree(String),
}

/// A stored grant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActiveGrant {
    pattern: CommandPattern,
    holder: Holder,
    created_at_unix_ms: u64,
    expires_at_unix_ms: u64,
    max_risk: RiskLevel,
}

impl ActiveGrant {
    /// The highest risk of an action this grant covers: the risk of the
    /// action the user approved when they gave it.
    pub fn max_risk(&self) -> &RiskLevel {
        &self.max_risk
    }

    pub fn pattern(&self) -> &CommandPattern {
        &self.pattern
    }

    pub fn expires_at_unix_ms(&self) -> u64 {
        self.expires_at_unix_ms
    }

    /// Whether the grant is valid at `now`. A time before its creation means
    /// that the clock was set back, and then the grant does not count.
    pub fn is_live(&self, now_unix_ms: u64) -> bool {
        (self.created_at_unix_ms..self.expires_at_unix_ms).contains(&now_unix_ms)
    }

    fn is_for(&self, context: &Context) -> bool {
        match &self.holder {
            Holder::Session { harness, session_id } => *harness == context.harness && *session_id == context.session_id,
            Holder::Repository(root) | Holder::Worktree(root) => context.repository_root.as_deref() == Some(root),
        }
    }
}

/// The grants of one daemon.
#[derive(Debug, Clone, Default)]
pub struct GrantStore {
    grants: Vec<ActiveGrant>,
}

impl GrantStore {
    pub fn new() -> Self {
        Self::default()
    }

    /// Stores a grant for the session or the repository of `context`, which
    /// must be the context of the action that the user approved. The grant
    /// starts at `context.now_unix_ms`. It covers actions of low and medium
    /// risk; use [`GrantStore::add_from`] when the risk of the approved
    /// action is known.
    pub fn add(&mut self, grant: &PatternGrant, context: &Context) -> Result<&ActiveGrant, GrantError> {
        self.add_from(grant, context, &RiskLevel::Medium)
    }

    /// As [`GrantStore::add`], for a grant the user gave while approving an
    /// action of risk `origin_risk`. The grant never covers an action of a
    /// higher risk than that one, and never one of high risk or above.
    pub fn add_from(
        &mut self,
        grant: &PatternGrant,
        context: &Context,
        origin_risk: &RiskLevel,
    ) -> Result<&ActiveGrant, GrantError> {
        let pattern = CommandPattern::for_allow(&grant.pattern)?;
        if grant.ttl_seconds == 0 {
            return Err(GrantError::NoLifetime);
        }
        let holder = match grant.scope {
            GrantScope::Session => {
                Holder::Session { harness: context.harness.clone(), session_id: context.session_id.clone() }
            }
            GrantScope::Repository => {
                Holder::Repository(context.repository_root.clone().ok_or(GrantError::NoRepository)?)
            }
            GrantScope::Worktree => Holder::Worktree(context.repository_root.clone().ok_or(GrantError::NoRepository)?),
        };
        let now = context.now_unix_ms;
        let lifetime = u64::from(grant.ttl_seconds.min(MAX_TTL_SECONDS)) * 1000;
        self.grants.retain(|g| g.is_live(now));
        self.grants.push(ActiveGrant {
            pattern,
            holder,
            created_at_unix_ms: now,
            expires_at_unix_ms: now.saturating_add(lifetime),
            max_risk: origin_risk.clone().min(RiskLevel::Medium),
        });
        Ok(&self.grants[self.grants.len() - 1])
    }

    /// The grants that apply to an action in `context` at its time.
    pub fn active<'g>(&'g self, context: &'g Context) -> impl Iterator<Item = &'g ActiveGrant> {
        self.grants.iter().filter(|g| g.is_live(context.now_unix_ms) && g.is_for(context))
    }

    /// Drops every grant of a session, for when it ends.
    pub fn end_session(&mut self, harness: &str, session_id: &str) {
        let ended = Holder::Session { harness: harness.to_owned(), session_id: session_id.to_owned() };
        self.grants.retain(|g| g.holder != ended);
    }

    /// Drops everything.
    pub fn clear(&mut self) {
        self.grants.clear();
    }
}
