//! Report of readiness to Azure: without it Azure counts the machine as not
//! started and reboots it.
//!
//! The guest asks the wire server ([`WIRE_SERVER`]) for the goal state
//! ([`GOAL_STATE`]), takes three numbers out of it ([`GoalState::parse`]) and
//! posts [`Ready`] to [`HEALTH`]. Requests carry [`HEADERS`]. This is what
//! Microsoft describes for images without the Azure agent ("Creating
//! generalized images without a provisioning agent").

use core::fmt;

/// Address of the wire server, the same in every Azure network; port 80.
pub const WIRE_SERVER: [u8; 4] = [168, 63, 129, 16];
pub const GOAL_STATE: &str = "/machine/?comp=goalstate";
pub const HEALTH: &str = "/machine/?comp=health";
/// Headers of both requests, each ending in `\r\n`.
pub const HEADERS: &str = "x-ms-version: 2012-11-30\r\nx-ms-agent-name: wsos\r\n";
pub const CONTENT_TYPE: &str = "text/xml;charset=utf-8";

/// Longest value taken from the goal state.
const MAX_VALUE: usize = 128;

/// What the report must name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GoalState<'a> {
    pub incarnation: &'a str,
    pub container: &'a str,
    pub instance: &'a str,
}

impl<'a> GoalState<'a> {
    /// Takes `Incarnation`, `Container/ContainerId` and the `InstanceId` of
    /// the first `RoleInstance`. Values go into the report as they are, so
    /// only letters, digits, `-`, `.` and `_` are accepted.
    pub fn parse(xml: &'a str) -> Option<Self> {
        let container = after(xml, "<Container>")?;
        let instance = after(container, "<RoleInstance>")?;
        Some(Self {
            incarnation: text(xml, "<Incarnation>")?,
            container: text(container, "<ContainerId>")?,
            instance: text(instance, "<InstanceId>")?,
        })
    }
}

fn after<'a>(xml: &'a str, tag: &str) -> Option<&'a str> {
    xml.find(tag).map(|at| &xml[at + tag.len()..])
}

/// Text of the first element with the opening `tag` (`<Name>`), trimmed.
fn text<'a>(xml: &'a str, tag: &str) -> Option<&'a str> {
    let rest = after(xml, tag)?;
    let value = rest[..rest.find('<')?].trim();
    let fine = |c: char| c.is_ascii_alphanumeric() || matches!(c, '-' | '.' | '_');
    (!value.is_empty() && value.len() <= MAX_VALUE && value.chars().all(fine)).then_some(value)
}

/// Body of the health report.
pub struct Ready<'a>(pub &'a GoalState<'a>);

impl fmt::Display for Ready<'_> {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        let g = self.0;
        write!(
            f,
            "<?xml version=\"1.0\" encoding=\"utf-8\"?>\
             <Health xmlns:xsi=\"http://www.w3.org/2001/XMLSchema-instance\" \
             xmlns:xsd=\"http://www.w3.org/2001/XMLSchema\">\
             <GoalStateIncarnation>{}</GoalStateIncarnation>\
             <Container><ContainerId>{}</ContainerId>\
             <RoleInstanceList><Role><InstanceId>{}</InstanceId>\
             <Health><State>Ready</State></Health>\
             </Role></RoleInstanceList></Container></Health>",
            g.incarnation, g.container, g.instance
        )
    }
}
