//! Small fixed-width values the optimal parse carries from one position to
//! the next. Each operation is a plain loop over an array with no branch in
//! it, which the compiler turns into vector instructions.

/// Eight prices, lengths or distances.
#[derive(Clone, Copy)]
pub(super) struct Lanes8([i32; 8]);

impl Lanes8 {
    #[inline(always)]
    pub(super) fn splat(value: i32) -> Self {
        Self([value; 8])
    }

    #[inline(always)]
    pub(super) fn new(lanes: [i32; 8]) -> Self {
        Self(lanes)
    }

    #[inline(always)]
    pub(super) fn to_array(self) -> [i32; 8] {
        self.0
    }

    #[inline(always)]
    pub(super) fn add(self, other: Self) -> Self {
        Self(std::array::from_fn(|lane| self.0[lane] + other.0[lane]))
    }

    /// `other` in the lanes where `mask` is all ones, `self` where it is zero.
    #[inline(always)]
    pub(super) fn blend(self, other: Self, mask: Self) -> Self {
        Self(std::array::from_fn(|lane| {
            (self.0[lane] & !mask.0[lane]) | (other.0[lane] & mask.0[lane])
        }))
    }

    /// All ones in the lanes that are below `other`'s.
    #[inline(always)]
    pub(super) fn below(self, other: Self) -> Self {
        Self(std::array::from_fn(|lane| {
            -i32::from(self.0[lane] < other.0[lane])
        }))
    }

    /// Drops the first lane and returns it, moving the others down one and
    /// putting `next` in the last.
    #[inline(always)]
    pub(super) fn slide(&mut self, next: i32) -> i32 {
        let [first, rest @ ..] = self.0;
        let [a, b, c, d, e, f, g] = rest;
        self.0 = [a, b, c, d, e, f, g, next];
        first
    }
}

/// The four distances a match can repeat, most recent first.
#[derive(Clone, Copy)]
pub(super) struct RecentDistances(pub(super) [u32; 4]);

impl RecentDistances {
    #[inline(always)]
    pub(super) fn contains(self, distance: u32) -> bool {
        self.0
            .iter()
            .fold(false, |any, &known| any | (known == distance))
    }

    /// What is remembered once a match at `distance` is taken. It goes to the
    /// front, and those ahead of where it was move back one.
    #[inline(always)]
    pub(super) fn remember(self, distance: u32) -> Self {
        let [first, second, third, fourth] = self.0;
        let at_first = distance == first;
        let to_second = at_first | (distance == second);
        let to_third = to_second | (distance == third);
        Self([
            distance,
            if at_first { second } else { first },
            if to_second { third } else { second },
            if to_third { fourth } else { third },
        ])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_slide_returns_the_first_lane_and_appends_the_next() {
        let mut lanes = Lanes8::new([1, 2, 3, 4, 5, 6, 7, 8]);
        assert_eq!(lanes.slide(9), 1);
        assert_eq!(lanes.to_array(), [2, 3, 4, 5, 6, 7, 8, 9]);
    }

    #[test]
    fn a_blend_takes_only_the_lanes_strictly_below() {
        let old = Lanes8::new([5, 5, 5, 5, -1, i32::MAX, 0, 7]);
        let offer = Lanes8::new([4, 5, 6, i32::MIN, -2, 0, 0, 8]);
        assert_eq!(
            old.blend(offer, offer.below(old)).to_array(),
            [4, 5, 5, i32::MIN, -2, 0, 0, 7]
        );
    }

    #[test]
    fn a_remembered_distance_moves_to_the_front() {
        let recent = RecentDistances([10, 20, 30, 40]);
        for (distance, expected) in [
            (10, [10, 20, 30, 40]),
            (20, [20, 10, 30, 40]),
            (30, [30, 10, 20, 40]),
            (40, [40, 10, 20, 30]),
            (50, [50, 10, 20, 30]),
        ] {
            assert_eq!(recent.remember(distance).0, expected);
            assert_eq!(recent.contains(distance), distance != 50);
        }
    }
}
