use super::*;

#[test]
fn steps_follow_engine_phases() {
    assert_eq!(AnalysisRun::step_of(&Phase::Preparing), 0);
    assert_eq!(AnalysisRun::step_of(&Phase::Rules), 1);
    assert_eq!(AnalysisRun::step_of(&Phase::Analyzing { files: 3 }), 3);
    assert_eq!(AnalysisRun::step_of(&Phase::Scoring), STEPS - 1);
}

#[test]
fn step_durations_use_a_decimal_comma() {
    assert_eq!(seconds(Duration::from_millis(2_400)), "2,4 s");
    assert_eq!(seconds(Duration::ZERO), "0,0 s");
}
