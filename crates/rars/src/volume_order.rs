use crate::volume_extract::{PlacedVolume, VolumeNumber};
use crate::{Error, ParsedFile, Result};

/// Checks a set's volumes in turn against the numbers their headers record.
pub struct VolumeOrder {
    index: u64,
    /// RAR 5's number for the first volume given, so a run starting later in a set still reads.
    start: u64,
    previous: Option<VolumeNumber>,
}

impl VolumeOrder {
    pub fn after(first: &ParsedFile) -> Self {
        Self::starting(first.volume_number())
    }

    pub fn next(&mut self, volume: &ParsedFile) -> Result<()> {
        self.follows(volume.volume_number())
    }

    pub(crate) fn starting(first: Option<VolumeNumber>) -> Self {
        let start = match first {
            Some(VolumeNumber::Absolute(number)) => number,
            _ => 0,
        };
        Self {
            index: 0,
            start,
            previous: first,
        }
    }

    /// The next volume's number, if it records one: RAR 5's counts from the set's start, RAR
    /// 1.5-4's on from the one before, wrapping at 16 bits.
    pub(crate) fn follows(&mut self, number: Option<VolumeNumber>) -> Result<()> {
        self.index += 1;
        let previous = std::mem::replace(&mut self.previous, number);
        let follows = match number {
            Some(VolumeNumber::Absolute(number)) => number == self.start.wrapping_add(self.index),
            Some(VolumeNumber::Relative(number)) => !matches!(previous,
                Some(VolumeNumber::Relative(previous)) if number != previous.wrapping_add(1)),
            None => true,
        };
        if follows {
            Ok(())
        } else {
            Err(Error::VolumeOutOfOrder)
        }
    }
}

pub(crate) fn check_set<V: std::borrow::Borrow<ParsedFile>>(archives: &[V]) -> Result<()> {
    let Some((first, later)) = archives.split_first() else {
        return Ok(());
    };
    let mut order = VolumeOrder::after(first.borrow());
    later.iter().enumerate().try_for_each(|(index, volume)| {
        order
            .next(volume.borrow())
            .map_err(|error| Error::InVolume {
                index: index + 1,
                source: Box::new(error),
            })
    })
}
