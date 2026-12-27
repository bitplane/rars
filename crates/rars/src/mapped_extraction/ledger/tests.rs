use super::*;

#[test]
fn a_spill_whose_bytes_are_let_go_of_meanwhile_leaves_no_file() {
    let root = crate::scratch::case("mapped-spill-overtaken");
    let path = root.join("volume.rars-spill");
    let mut hold = Hold::new(path.clone()).unwrap();
    for wrote in [false, true] {
        let serial = hold.insert(0, [1; 100].into());
        let spilling = hold.reserve_spill(serial).unwrap().unwrap();
        hold.release(&(0..100), serial);
        assert!(path.exists());
        hold.commit_spill(&spilling, wrote);
        assert!(!path.exists(), "{wrote}");
    }
}
