#[test]
fn durations_read_naturally() {
    assert_eq!(super::duration_label(2.44), "2,4 s");
    assert_eq!(super::duration_label(154.), "2 min 34 s");
}
