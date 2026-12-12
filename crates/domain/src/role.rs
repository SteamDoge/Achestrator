//! Principal roles. Management authority and contributing compute are granted separately.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    /// Invite, approve, revoke; implies `Manage`.
    Owner,
    /// See nodes and jobs, upload inputs, submit and cancel jobs.
    Manage,
    /// Heartbeat and claim leases as a worker node.
    Compute,
}

impl Role {
    pub fn as_str(self) -> &'static str {
        match self {
            Role::Owner => "owner",
            Role::Manage => "manage",
            Role::Compute => "compute",
        }
    }

    pub fn parse(s: &str) -> Option<Role> {
        match s {
            "owner" => Some(Role::Owner),
            "manage" => Some(Role::Manage),
            "compute" => Some(Role::Compute),
            _ => None,
        }
    }
}

/// A small set of roles with a canonical comma-separated text form (`owner,manage,compute`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct Roles {
    owner: bool,
    manage: bool,
    compute: bool,
}

impl Roles {
    pub fn empty() -> Self {
        Self::default()
    }

    pub fn from_slice(roles: &[Role]) -> Self {
        let mut r = Self::default();
        for role in roles {
            r.insert(*role);
        }
        r
    }

    pub fn insert(&mut self, role: Role) {
        match role {
            Role::Owner => {
                self.owner = true;
                self.manage = true;
            }
            Role::Manage => self.manage = true,
            Role::Compute => self.compute = true,
        }
    }

    pub fn has(&self, role: Role) -> bool {
        match role {
            Role::Owner => self.owner,
            Role::Manage => self.manage,
            Role::Compute => self.compute,
        }
    }

    pub fn is_empty(&self) -> bool {
        !(self.owner || self.manage || self.compute)
    }

    /// True when every role in `self` is also in `other`.
    pub fn is_subset_of(&self, other: &Roles) -> bool {
        (!self.owner || other.owner)
            && (!self.manage || other.manage)
            && (!self.compute || other.compute)
    }

    pub fn to_vec(&self) -> Vec<Role> {
        let mut v = Vec::new();
        if self.owner {
            v.push(Role::Owner);
        }
        if self.manage {
            v.push(Role::Manage);
        }
        if self.compute {
            v.push(Role::Compute);
        }
        v
    }

    pub fn to_text(&self) -> String {
        self.to_vec()
            .iter()
            .map(|r| r.as_str())
            .collect::<Vec<_>>()
            .join(",")
    }

    pub fn parse_text(s: &str) -> Option<Self> {
        let mut r = Self::default();
        for part in s.split(',').map(str::trim).filter(|p| !p.is_empty()) {
            r.insert(Role::parse(part)?);
        }
        Some(r)
    }
}

impl Serialize for Roles {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        self.to_vec().serialize(s)
    }
}

impl<'de> Deserialize<'de> for Roles {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        Ok(Roles::from_slice(&Vec::<Role>::deserialize(d)?))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn owner_implies_manage_and_text_round_trips() {
        let r = Roles::from_slice(&[Role::Owner]);
        assert!(r.has(Role::Manage));
        assert_eq!(r.to_text(), "owner,manage");
        assert_eq!(Roles::parse_text("owner,manage").unwrap(), r);
        assert!(Roles::parse_text("root").is_none());
        let c = Roles::from_slice(&[Role::Compute]);
        assert!(c.is_subset_of(&Roles::from_slice(&[Role::Manage, Role::Compute])));
        assert!(!r.is_subset_of(&c));
    }
}
