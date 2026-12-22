//! The encoder's parts as its tests call them.
use super::*;

pub(super) fn table_lengths_for_tokens(
    tokens: &[EncodeToken],
    distance_size: usize,
) -> Result<OwnedLengths> {
    table_lengths_with_filters(tokens, &[], distance_size)
}

pub(super) fn table_lengths_with_filters(
    tokens: &[EncodeToken],
    filters: &[EncodeFilter],
    distance_size: usize,
) -> Result<OwnedLengths> {
    table_lengths_with_allowance(tokens, filters, distance_size, &Allowance::default())
}

pub(super) fn table_lengths_with_allowance(
    tokens: &[EncodeToken],
    filters: &[EncodeFilter],
    distance_size: usize,
    allowance: &Allowance,
) -> Result<OwnedLengths> {
    stream_lengths_and_bits(tokens.iter().copied(), filters, distance_size, allowance)
        .map(|(lengths, _)| lengths)
}

/// The count [`lengths_and_payload_bits`] takes from the symbol frequencies,
/// by walking the tokens and pricing each.
pub(super) fn token_stream_bits(
    tokens: &[EncodeToken],
    filters: &[EncodeFilter],
    lengths: &OwnedLengths,
    distance_size: usize,
) -> Result<usize> {
    let version = u8::from(distance_size == DISTANCE_TABLE_SIZE_70);
    let allowance = lengths.main.allowance();
    let (_, mut bits) = encode_table_slices(lengths.slices(), version, &allowance)?;
    let prices = TokenPrices {
        lengths: lengths.slices(),
    };
    let mut state = EncoderMatchState::default();
    for &filter in filters {
        let mut writer = BitWriter::with_allowance(&allowance);
        try_write_filter(&mut writer, filter)?;
        bits += usize::from(lengths.main[256]) + writer.bit_len();
    }
    for &token in tokens {
        match token {
            EncodeToken::Literal(byte) => bits += prices.literal(byte),
            EncodeToken::Match { length, distance } => {
                bits += prices.match_cost(&state, length, distance, distance_size)?;
                state.remember(length, distance);
            }
            EncodeToken::Filter(_) => unreachable!("filters are passed separately"),
        }
    }
    Ok(bits)
}

impl TokenPrices<'_> {
    pub(super) fn match_cost(
        &self,
        state: &EncoderMatchState,
        length: usize,
        distance: usize,
        distance_size: usize,
    ) -> Result<usize> {
        Ok(match state.encode_match(length, distance, distance_size)? {
            EncodedMatch::LastLengthRepeat => Self::code(self.lengths.main[257]),
            EncodedMatch::RepeatDistance {
                index, length_slot, ..
            } => {
                Self::code(self.lengths.main[258 + index])
                    + Self::code(self.lengths.length[length_slot])
                    + usize::from(length_slot_extra_bits(length_slot))
            }
            EncodedMatch::New {
                length_slot,
                distance_slot,
                distance_extra,
                distance_bit_count,
                ..
            } => {
                let align = if distance_bit_count >= 4 {
                    distance_bit_count - 4 + Self::code(self.lengths.align[distance_extra & 0x0f])
                } else {
                    distance_bit_count
                };
                Self::code(self.lengths.main[262 + length_slot])
                    + usize::from(length_slot_extra_bits(length_slot))
                    + Self::code(self.lengths.distance[distance_slot])
                    + align
            }
        })
    }
}
