//! The lazy LZ parse's choices, shared by the RAR 2.9 and RAR 5 encoders.

/// A match the parse could take at one position, scored by what it saves:
/// so much per byte covered, less its estimated coded cost in bits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct MatchCandidate {
    pub(crate) length: usize,
    pub(crate) distance: usize,
    pub(crate) score: isize,
}

impl MatchCandidate {
    /// Keeps `self` in `best` if it scores higher, or ties and is longer, or
    /// ties at the same length and is nearer.
    #[inline]
    pub(crate) fn offer(self, best: &mut Option<Self>) {
        if best.is_none_or(|best| {
            self.score > best.score
                || (self.score == best.score
                    && (self.length > best.length
                        || (self.length == best.length && self.distance < best.distance)))
        }) {
            *best = Some(self);
        }
    }
}

/// What a skipped literal costs a deferred match, per position skipped.
const SKIPPED_LITERAL_SCORE: isize = 8;

/// Whether to emit a literal instead of `current` because a better match
/// starts within `lookahead` positions, judged by `best_at`. Also returns the
/// match one position on, when it was looked up, so the next step can take it
/// instead of searching again.
#[inline]
pub(crate) fn defer(
    pos: usize,
    end: usize,
    lookahead: usize,
    current: MatchCandidate,
    mut best_at: impl FnMut(usize) -> Option<MatchCandidate>,
) -> (bool, Option<MatchCandidate>) {
    let mut cached_next = None;
    for skipped in 1..=lookahead.max(1) {
        if pos + skipped >= end {
            break;
        }
        let next = best_at(pos + skipped);
        if skipped == 1 {
            cached_next = next;
        }
        let skipped_score = skipped as isize * SKIPPED_LITERAL_SCORE;
        if next.is_some_and(|next| next.score > current.score + skipped_score) {
            return (true, cached_next);
        }
    }
    (false, None)
}
