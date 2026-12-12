use super::{Allowance, Error};

/// Runs `run` once with nothing refused, then once for each growth it asked
/// for with that growth refused. Every refusal must come back as plain
/// [`Error::Cancelled`] with nothing left charged, and there must be at least
/// `min_attempts` of them. Returns how many there were.
///
/// `run` has to ask for the same growths in the same order every time, so a
/// parse that may or may not go parallel needs its threads pinned.
#[track_caller]
pub(crate) fn assert_each_refusal<T, E>(
    label: impl std::fmt::Display,
    min_attempts: usize,
    mut run: impl FnMut(&Allowance) -> std::result::Result<T, E>,
) -> usize
where
    E: From<Error> + PartialEq + std::fmt::Debug,
{
    let baseline = Allowance::refusing(usize::MAX);
    if let Err(error) = run(&baseline) {
        panic!("{label}: failed with nothing refused: {error:?}");
    }
    let attempts = baseline.attempts();
    assert!(
        attempts >= min_attempts,
        "{label}: {attempts} allocations, expected at least {min_attempts}"
    );
    assert_eq!(baseline.used(), 0, "{label}: nothing refused");
    for index in 0..attempts {
        let budget = Allowance::refusing(index);
        match run(&budget) {
            Ok(_) => panic!("{label}: allocation {index} refused, yet the run succeeded"),
            Err(error) => assert_eq!(
                error,
                E::from(Error::Cancelled),
                "{label}: allocation {index}"
            ),
        }
        assert_eq!(budget.used(), 0, "{label}: allocation {index}");
    }
    attempts
}
