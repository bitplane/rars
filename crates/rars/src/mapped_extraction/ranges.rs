use std::collections::BTreeMap;
use std::iter::once;
use std::ops::Range;

// Disjoint, non-touching ranges.
#[derive(Debug, Default, Clone)]
pub(super) struct RangeSet(BTreeMap<u64, u64>);

/// `ranges` in order, those that overlap or touch as one.
pub(super) fn merged(mut ranges: Vec<Range<u64>>) -> Vec<Range<u64>> {
    ranges.sort_by_key(|range| range.start);
    ranges.dedup_by(|next, last| {
        let touches = next.start <= last.end;
        if touches {
            last.end = last.end.max(next.end);
        }
        touches
    });
    ranges
}

/// `range` cut where the `held` parts of it, in order and none touching, start or stop, each piece with whether it is one.
pub(super) fn split_by(
    held: Vec<Range<u64>>,
    range: Range<u64>,
) -> impl Iterator<Item = (Range<u64>, bool)> {
    let mut pos = range.start;
    let pieces = held.into_iter().chain(once(range.end..range.end));
    pieces
        .flat_map(move |held| {
            let gap = pos..held.start;
            pos = held.end;
            [(gap, false), (held, true)]
        })
        .filter(|(piece, _)| piece.start < piece.end)
}

impl From<Vec<Range<u64>>> for RangeSet {
    fn from(ranges: Vec<Range<u64>>) -> Self {
        let ranges = merged(ranges).into_iter();
        Self(ranges.map(|range| (range.start, range.end)).collect())
    }
}

impl RangeSet {
    pub(super) fn insert(&mut self, range: Range<u64>) {
        if range.start >= range.end {
            return;
        }
        let mut start = range.start;
        let mut end = range.end;
        let touching: Vec<u64> = self
            .0
            .range(..=end)
            .rev()
            .take_while(|(_, &stop)| stop >= start)
            .map(|(&from, _)| from)
            .collect();
        for from in touching {
            let stop = self.0.remove(&from).expect("listed above");
            start = start.min(from);
            end = end.max(stop);
        }
        self.0.insert(start, end);
    }

    pub(super) fn remove(&mut self, range: Range<u64>) {
        let cut: Vec<(u64, u64)> = self
            .0
            .range(..range.end)
            .rev()
            .take_while(|(_, &stop)| stop > range.start)
            .map(|(&from, &stop)| (from, stop))
            .collect();
        for (from, stop) in cut {
            self.0.remove(&from);
            if from < range.start {
                self.0.insert(from, range.start);
            }
            if stop > range.end {
                self.0.insert(range.end, stop);
            }
        }
    }

    #[cfg(any(test, feature = "encryption"))]
    pub(super) fn overlaps(&self, range: &Range<u64>) -> bool {
        self.0
            .range(..range.end)
            .next_back()
            .is_some_and(|(_, &stop)| stop > range.start)
    }

    pub(super) fn overlapping(&self, range: &Range<u64>) -> Vec<Range<u64>> {
        let last_first = self.0.range(..range.end).rev();
        let mut held: Vec<_> = last_first
            .take_while(|(_, &stop)| stop > range.start)
            .map(|(&from, &stop)| from.max(range.start)..stop.min(range.end))
            .collect();
        held.reverse();
        held
    }

    pub(super) fn covers(&self, range: Range<u64>) -> bool {
        range.is_empty()
            || self
                .0
                .range(..=range.start)
                .next_back()
                .is_some_and(|(_, &stop)| stop >= range.end)
    }

    // `range` cut where the set starts or stops covering it, each piece with whether it is covered.
    pub(super) fn split(&self, range: Range<u64>) -> Vec<(Range<u64>, bool)> {
        split_by(self.overlapping(&range), range).collect()
    }

    pub(super) fn ranges(&self) -> Vec<Range<u64>> {
        self.0.iter().map(|(&from, &stop)| from..stop).collect()
    }

    pub(super) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub(super) fn len(&self) -> u64 {
        self.0.iter().map(|(from, stop)| stop - from).sum()
    }
}

/// What a run of bytes holds, counted from its first byte.
pub(super) trait Advance: Clone {
    fn advance(&self, by: u64) -> Self;
}

impl Advance for () {
    fn advance(&self, _: u64) {}
}

// Disjoint ranges, each with what holds its bytes.
pub(super) struct Runs<T>(BTreeMap<u64, (u64, T)>);

impl<T> Default for Runs<T> {
    fn default() -> Self {
        Self(BTreeMap::new())
    }
}

impl<T: Advance> Runs<T> {
    /// Holds `range` over anything held there before, which it returns.
    pub(super) fn insert(&mut self, range: Range<u64>, held: T) -> Vec<(Range<u64>, T)> {
        let replaced = self.cut(&range);
        self.0.insert(range.start, (range.end, held));
        replaced
    }

    pub(super) fn cut(&mut self, range: &Range<u64>) -> Vec<(Range<u64>, T)> {
        let removed = self.overlapping(range);
        if removed.is_empty() {
            return removed;
        }
        let starts = removed.iter().map(|(run, _)| run.start);
        for start in self.first_from(range.start).into_iter().chain(starts) {
            let Some((end, held)) = self.0.remove(&start) else {
                continue;
            };
            if end > range.end {
                let rest = held.advance(range.end - start);
                self.0.insert(range.end, (end, rest));
            }
            if start < range.start {
                self.0.insert(start, (range.start, held));
            }
        }
        removed
    }

    /// The parts outside `range` of the runs that cutting it would shorten.
    pub(super) fn left_by(&self, range: &Range<u64>) -> Vec<Range<u64>> {
        self.0
            .range(self.first_from(range.start).unwrap_or(range.start)..range.end)
            .flat_map(|(&start, &(end, _))| [start..range.start, range.end..end])
            .filter(|left| left.start < left.end)
            .collect()
    }

    /// The held parts of `range`.
    pub(super) fn overlapping(&self, range: &Range<u64>) -> Vec<(Range<u64>, T)> {
        self.0
            .range(self.first_from(range.start).unwrap_or(range.start)..range.end)
            .map(|(&start, (end, held))| {
                let from = start.max(range.start);
                (from..(*end).min(range.end), held.advance(from - start))
            })
            .collect()
    }

    /// `range` cut where what holds it changes, `None` where nothing does.
    pub(super) fn pieces(&self, range: Range<u64>) -> Vec<(Range<u64>, Option<T>)> {
        let mut pieces = Vec::new();
        let mut pos = range.start;
        for (run, held) in self.overlapping(&range) {
            if pos < run.start {
                pieces.push((pos..run.start, None));
            }
            pos = run.end;
            pieces.push((run, Some(held)));
        }
        if pos < range.end {
            pieces.push((pos..range.end, None));
        }
        pieces
    }

    pub(super) fn iter(&self) -> impl Iterator<Item = (Range<u64>, &T)> {
        self.0
            .iter()
            .map(|(&start, (end, held))| (start..*end, held))
    }

    /// Where what is held from `pos` on, without a gap, ends, cut at `end`; `pos` when nothing is held there.
    pub(super) fn run_to(&self, pos: u64, end: u64) -> u64 {
        let mut to = pos;
        let from = self.first_from(pos).unwrap_or(pos);
        for (&start, &(stop, _)) in self.0.range(from..end) {
            if start > to {
                break;
            }
            to = stop.min(end);
        }
        to
    }

    /// The parts of `range` without the runs there that are `wanted`.
    pub(super) fn without(
        &self,
        range: &Range<u64>,
        wanted: impl Fn(&T) -> bool,
    ) -> Vec<Range<u64>> {
        let mut parts = Vec::new();
        let mut pos = range.start;
        for (run, held) in self.overlapping(range) {
            if wanted(&held) {
                parts.push(pos..run.start);
                pos = run.end;
            }
        }
        parts.push(pos..range.end);
        parts.retain(|part| part.start < part.end);
        parts
    }

    /// The held parts of `range`, those that touch as one.
    pub(super) fn covered(&self, range: &Range<u64>) -> Vec<Range<u64>> {
        let mut covered: Vec<Range<u64>> = Vec::new();
        for (&start, &(stop, _)) in self.0.range(..range.end).rev() {
            if stop <= range.start {
                break;
            }
            let run = start.max(range.start)..stop.min(range.end);
            match covered.last_mut() {
                Some(next) if next.start == run.end => next.start = run.start,
                _ => covered.push(run),
            }
        }
        covered.reverse();
        covered
    }

    // Where a run over `pos` that starts before it starts.
    fn first_from(&self, pos: u64) -> Option<u64> {
        let (&start, (end, _)) = self.0.range(..pos).next_back()?;
        (*end > pos).then_some(start)
    }
}

#[cfg(test)]
mod tests;
