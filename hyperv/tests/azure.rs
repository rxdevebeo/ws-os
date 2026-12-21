//! Report of readiness: the goal state as the wire server sends it, and
//! answers a hostile network could put in its place.

use wsos_hyperv::azure::*;

const GOAL: &str = r#"<?xml version="1.0" encoding="utf-8"?>
<GoalState xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:noNamespaceSchemaLocation="goalstate10.xsd">
  <Version>2012-11-30</Version>
  <Incarnation>1</Incarnation>
  <Machine>
    <ExpectedState>Started</ExpectedState>
    <StopRolesDeadlineHint>300000</StopRolesDeadlineHint>
  </Machine>
  <Container>
    <ContainerId>8b7d4c1e-21a5-4ba4-a7a2-7f5f3c1b2e0d</ContainerId>
    <RoleInstanceList>
      <RoleInstance>
        <InstanceId>0f3a1c2b-4d5e-6f70-8192-a3b4c5d6e7f8._wsos-vm</InstanceId>
        <State>Started</State>
      </RoleInstance>
    </RoleInstanceList>
  </Container>
</GoalState>
"#;

#[test]
fn goal_state_and_report() {
    let goal = GoalState::parse(GOAL).unwrap();
    assert_eq!(
        goal,
        GoalState {
            incarnation: "1",
            container: "8b7d4c1e-21a5-4ba4-a7a2-7f5f3c1b2e0d",
            instance: "0f3a1c2b-4d5e-6f70-8192-a3b4c5d6e7f8._wsos-vm",
        }
    );
    let report = Ready(&goal).to_string();
    for part in [
        "<GoalStateIncarnation>1</GoalStateIncarnation>",
        "<Container><ContainerId>8b7d4c1e-21a5-4ba4-a7a2-7f5f3c1b2e0d</ContainerId>",
        "<Role><InstanceId>0f3a1c2b-4d5e-6f70-8192-a3b4c5d6e7f8._wsos-vm</InstanceId>",
        "<Health><State>Ready</State></Health>",
    ] {
        assert!(report.contains(part), "{report}");
    }
    assert!(report.starts_with("<?xml") && report.ends_with("</Health>"));
}

#[test]
fn bad_goal_states() {
    // A value that would change the report, empty or too long; missing parts.
    for bad in [
        GOAL.replace(">1<", "><b>1</b><"),
        GOAL.replace(">1<", ">1&lt;x<"),
        GOAL.replace(">1<", "> <"),
        GOAL.replace(">1<", &format!(">{}<", "9".repeat(129))),
        GOAL.replace("<Container>", "<Box>"),
        GOAL.replace("<RoleInstance>", "<Role>"),
        GOAL.replace("<InstanceId>", "<Id>"),
        GOAL[..GOAL.find("<InstanceId>").unwrap() + 14].to_string(),
        String::new(),
    ] {
        assert_eq!(GoalState::parse(&bad), None, "{bad}");
    }
    // The instance of the first role is the one reported.
    let two = GOAL.replace(
        "<RoleInstanceList>",
        "<RoleInstanceList><RoleInstance><InstanceId>first</InstanceId></RoleInstance>",
    );
    assert_eq!(GoalState::parse(&two).unwrap().instance, "first");
}
