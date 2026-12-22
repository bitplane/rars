use super::*;

#[derive(Default)]
struct Bits {
    bytes: Vec<u8>,
    len: usize,
}

impl Bits {
    fn write_bits(&mut self, value: usize, count: usize) {
        for bit in (0..count).rev() {
            if self.len.is_multiple_of(8) {
                self.bytes.push(0);
            }
            if value >> bit & 1 != 0 {
                *self.bytes.last_mut().unwrap() |= 0x80 >> (self.len % 8);
            }
            self.len += 1;
        }
    }
}

// Every code is two bits: A 00, B 01, filter 10, match 11 (length 2, distance 2).
fn writer() -> Bits {
    let mut lengths = TableLengths {
        main: vec![0; MAIN_TABLE_SIZE],
        distance: vec![0; DISTANCE_TABLE_SIZE_50],
        align: vec![0; ALIGN_TABLE_SIZE],
        length: vec![0; LENGTH_TABLE_SIZE],
    };
    lengths.main[b'A' as usize] = 2;
    lengths.main[b'B' as usize] = 2;
    lengths.main[256] = 2;
    lengths.main[262] = 2;
    lengths.distance[1] = 1;
    let (bytes, len) = encode_table_lengths_with_bit_count(&lengths, 0).unwrap();
    Bits { bytes, len }
}

fn literals(writer: &mut Bits, text: &[u8]) {
    for &byte in text {
        match byte {
            b'A' => writer.write_bits(0b00, 2),
            b'B' => writer.write_bits(0b01, 2),
            _ => panic!("only A and B have codes"),
        }
    }
}

fn a_match(writer: &mut Bits) {
    writer.write_bits(0b11, 2);
    writer.write_bits(0, 1);
}

// A filter over 8 bytes from the position it is read at; kind 0 is delta.
fn filter_record(writer: &mut Bits, kind: usize) {
    writer.write_bits(0b10, 2);
    writer.write_bits(0, 2);
    writer.write_bits(0, 8);
    writer.write_bits(0, 2);
    writer.write_bits(8, 8);
    writer.write_bits(kind, 3);
    if kind == 0 {
        writer.write_bits(0, 5);
    }
}

fn block(writer: Bits, has_tables: bool, is_last: bool) -> Vec<u8> {
    encode_compressed_block(&writer.bytes, writer.len, has_tables, is_last).unwrap()
}

fn single_block(build: impl FnOnce(&mut Bits)) -> Vec<u8> {
    let mut writer = writer();
    build(&mut writer);
    block(writer, true, true)
}

// The buffered decoder, then the streamed one serially and with block workers.
fn decode_every_way(stream: &[u8], declared: usize) -> Vec<Result<Vec<u8>>> {
    decode_chain_every_way(&[(stream, declared)])
        .into_iter()
        .map(|mut chain| chain.pop().unwrap())
        .collect()
}

// Each way decodes the members in turn as one solid stream.
fn decode_chain_every_way(members: &[(&[u8], usize)]) -> Vec<Vec<Result<Vec<u8>>>> {
    let mut buffered = Unpack50Decoder::new();
    let mut outcomes = vec![members
        .iter()
        .enumerate()
        .map(|(index, &(stream, declared))| {
            buffered.decode_member_with_dictionary(
                stream,
                0,
                declared,
                DEFAULT_DICTIONARY_SIZE,
                index != 0,
                DecodeMode::Lz,
            )
        })
        .collect()];
    for workers in [0, 1, 2, 8] {
        let mut decoder = Unpack50Decoder::new().with_decode_workers(workers);
        outcomes.push(
            members
                .iter()
                .enumerate()
                .map(|(index, &(stream, declared))| {
                    let mut out = Vec::new();
                    let result = decoder.decode_member_from_reader_with_dictionary_to_sink(
                        &mut &*stream,
                        0,
                        declared,
                        DEFAULT_DICTIONARY_SIZE,
                        index != 0,
                        |chunk| {
                            match chunk {
                                DecodedChunk::Bytes(bytes) => out.extend_from_slice(bytes),
                                DecodedChunk::Repeated { byte, len } => {
                                    out.extend(std::iter::repeat_n(byte, len));
                                }
                            }
                            Ok::<(), std::convert::Infallible>(())
                        },
                    );
                    match result {
                        Ok(()) => Ok(out),
                        Err(StreamDecodeError::Decode(error)) => Err(error),
                        Err(error) => panic!("{error:?}"),
                    }
                })
                .collect(),
        );
    }
    outcomes
}

fn assert_refused(stream: &[u8], declared: usize) {
    for outcome in decode_every_way(stream, declared) {
        assert_eq!(outcome, Err(PAST_DECLARED));
    }
}

fn assert_decodes(stream: &[u8], declared: usize, expected: &[u8]) {
    for outcome in decode_every_way(stream, declared) {
        assert_eq!(outcome.as_deref(), Ok(expected));
    }
}

#[test]
fn a_rar5_member_with_a_literal_past_its_declared_size_is_refused() {
    let stream = single_block(|writer| literals(writer, b"ABAB"));
    assert_refused(&stream, 3);
    assert_refused(&stream, 0);
    assert_decodes(&stream, 4, b"ABAB");
}

#[test]
fn a_rar5_member_with_a_match_past_its_declared_size_is_refused() {
    let stream = single_block(|writer| {
        literals(writer, b"AB");
        a_match(writer);
    });
    assert_refused(&stream, 2);
    assert_decodes(&stream, 4, b"ABAB");
}

#[test]
fn a_literal_after_a_trailing_filter_record_is_refused() {
    let stream = single_block(|writer| {
        literals(writer, b"AB");
        filter_record(writer, 0);
        literals(writer, b"B");
    });
    assert_refused(&stream, 2);
}

#[test]
fn a_trailing_filter_record_with_nothing_after_it_stays_legal() {
    let stream = single_block(|writer| {
        literals(writer, b"ABAB");
        filter_record(writer, 0);
    });
    assert_decodes(&stream, 4, b"ABAB");
}

#[test]
fn an_empty_last_block_stays_legal() {
    let mut first = writer();
    literals(&mut first, b"ABAB");
    let stream = [
        block(first, true, false),
        block(Bits::default(), false, true),
    ]
    .concat();
    assert_decodes(&stream, 4, b"ABAB");
}

#[test]
fn a_last_block_without_the_final_flag_stays_legal() {
    let mut first = writer();
    literals(&mut first, b"ABAB");
    let unflagged = block(first, true, false);
    assert_decodes(&unflagged, 4, b"ABAB");
    assert_decodes(&[&unflagged[..], &[0; 16]].concat(), 4, b"ABAB");
}

#[test]
fn spare_bits_after_the_last_symbol_stay_legal() {
    let mut writer = writer();
    literals(&mut writer, b"ABAB");
    // One spare bit: the zero padding after it would read as A, but no
    // whole code fits before the block's end.
    writer.write_bits(0, 1);
    let stream = block(writer, true, true);
    assert_decodes(&stream, 4, b"ABAB");
}

#[test]
fn zero_padding_after_the_last_symbol_stays_legal() {
    // Zero bits read as A here, but writers pad blocks with them.
    let stream = single_block(|writer| {
        literals(writer, b"ABAB");
        writer.write_bits(0, 32);
    });
    assert_decodes(&stream, 4, b"ABAB");
}

#[test]
fn a_match_that_straddles_the_declared_size_stays_legal() {
    let stream = single_block(|writer| {
        literals(writer, b"AB");
        a_match(writer);
    });
    assert_decodes(&stream, 3, b"ABA");
}

#[test]
fn a_literal_after_a_straddling_match_is_refused() {
    let stream = single_block(|writer| {
        literals(writer, b"AB");
        a_match(writer);
        literals(writer, b"B");
    });
    assert_refused(&stream, 3);
}

#[test]
fn a_trailing_filter_record_of_an_unsupported_type_stays_legal() {
    let stream = single_block(|writer| {
        literals(writer, b"ABAB");
        filter_record(writer, 4);
    });
    assert_decodes(&stream, 4, b"ABAB");
}

/// Each way stops at the record, so what comes after it doesn't matter: a
/// stream that ends early, one that fills the declared size, or a bad match.
#[test]
fn a_filter_past_the_declared_size_is_refused_at_its_record() {
    let refused = Err(Error::InvalidData("RAR 5 filter range exceeds output"));
    for (after, declared) in [(&b"A"[..], 9), (b"ABABAB", 8), (b"ABABAB", 9), (b"", 9)] {
        let stream = single_block(|writer| {
            literals(writer, b"AB");
            filter_record(writer, 0);
            literals(writer, after);
        });
        for outcome in decode_every_way(&stream, declared) {
            assert_eq!(outcome, refused, "{declared} after {}", after.len());
        }
    }
    // The same filter ends at the declared size of ten.
    let stream = single_block(|writer| {
        literals(writer, b"AB");
        filter_record(writer, 0);
        literals(writer, b"ABABABAB");
    });
    for outcome in decode_every_way(&stream, 10) {
        assert_eq!(outcome.map(|output| output.len()), Ok(10));
    }
}

// One-bit codes, C 0 and D 1, unlike every code in `writer`.
fn other_tables() -> Bits {
    let mut lengths = TableLengths {
        main: vec![0; MAIN_TABLE_SIZE],
        distance: vec![0; DISTANCE_TABLE_SIZE_50],
        align: vec![0; ALIGN_TABLE_SIZE],
        length: vec![0; LENGTH_TABLE_SIZE],
    };
    lengths.main[b'C' as usize] = 1;
    lengths.main[b'D' as usize] = 1;
    let (bytes, len) = encode_table_lengths_with_bit_count(&lengths, 0).unwrap();
    Bits { bytes, len }
}

// A member that reaches its declared size in a block that is not its last.
fn ended_before_a_tables_block(text: &[u8], trailing: impl FnOnce(&mut Bits)) -> Vec<u8> {
    let mut first = writer();
    literals(&mut first, text);
    let mut tables = other_tables();
    trailing(&mut tables);
    [block(first, true, false), block(tables, true, true)].concat()
}

fn reuses_tables(build: impl FnOnce(&mut Bits)) -> Vec<u8> {
    let mut writer = Bits::default();
    build(&mut writer);
    block(writer, false, true)
}

#[test]
fn a_solid_successor_takes_the_tables_of_a_block_after_the_declared_size() {
    // Long enough a text puts the tables block in a later batch of block workers.
    for len in [4, 4096] {
        let text: Vec<u8> = b"AB".iter().copied().cycle().take(len).collect();
        let first = ended_before_a_tables_block(&text, |_| {});
        let second = reuses_tables(|writer| {
            writer.write_bits(0b0, 1);
            writer.write_bits(0b0, 1);
            writer.write_bits(0b1, 1);
        });
        for chain in decode_chain_every_way(&[(&first, len), (&second, 3)]) {
            assert_eq!(chain, [Ok(text.clone()), Ok(b"CCD".to_vec())], "len={len}");
        }
    }
}

#[test]
fn a_literal_in_a_block_after_the_declared_size_is_refused() {
    let stream = ended_before_a_tables_block(b"ABAB", |writer| writer.write_bits(0b1, 1));
    assert_refused(&stream, 4);
}

/// The member fails, but its stream is whole: the next one still gets its
/// tables, and the bytes its matches reach back to.
#[test]
fn a_solid_successor_starts_where_a_member_that_failed_in_step_ends() {
    // In this block's one-bit codes, a repeat of a distance never set.
    let repeat = || {
        let mut lengths = TableLengths {
            main: vec![0; MAIN_TABLE_SIZE],
            distance: vec![0; DISTANCE_TABLE_SIZE_50],
            align: vec![0; ALIGN_TABLE_SIZE],
            length: vec![0; LENGTH_TABLE_SIZE],
        };
        lengths.main[b'A' as usize] = 1;
        lengths.main[258] = 1;
        lengths.length[0] = 1;
        let (bytes, len) = encode_table_lengths_with_bit_count(&lengths, 0).unwrap();
        let mut writer = Bits { bytes, len };
        writer.write_bits(0b1, 1);
        writer.write_bits(0b0, 1);
        block(writer, true, false)
    };
    let filter = |kind| {
        move || {
            let mut first = writer();
            literals(&mut first, b"AB");
            // From here on, for longer than any member.
            first.write_bits(0b10, 2);
            first.write_bits(0, 2);
            first.write_bits(0, 8);
            first.write_bits(3, 2);
            first.write_bits(0xffff_ff7f, 32);
            first.write_bits(kind, 3);
            if kind == 0 {
                first.write_bits(0, 5);
            }
            block(first, true, false)
        }
    };
    let cases: [(&dyn Fn() -> Vec<u8>, &str); 3] = [
        (&filter(0), "RAR 5 filter range exceeds output"),
        (&filter(4), "RAR 5 filter type is unsupported"),
        (&repeat, "RAR 5 repeat distance is not initialized"),
    ];
    // Long enough a member spans several batches of block workers.
    for blocks in [1, 400] {
        for (damaged, message) in &cases {
            let mut stream = damaged();
            for _ in 0..blocks {
                let mut more = writer();
                literals(&mut more, b"ABBA");
                stream.extend(block(more, true, false));
            }
            let mut last = other_tables();
            last.write_bits(0b0101, 4);
            stream.extend(block(last, true, true));
            let size = 2 + blocks * 4 + 4;

            let next = reuses_tables(|writer| writer.write_bits(0b110, 3));
            let mut reaching_back = writer();
            for _ in 0..3 {
                a_match(&mut reaching_back);
            }
            let reaching_back = block(reaching_back, true, true);
            let first = single_block(|writer| literals(writer, b"BBBB"));
            let chains = decode_chain_every_way(&[
                (&first, 4),
                (&stream, size),
                (&reaching_back, 6),
                (&first, 4),
                (&stream, size),
                (&next, 3),
            ]);
            for chain in chains {
                assert_eq!(chain[1], Err(Error::InvalidData(message)), "{message}");
                assert_eq!(chain[2].as_deref(), Ok(&b"CDCDCD"[..]), "{message}");
                assert_eq!(chain[5].as_deref(), Ok(&b"DDC"[..]), "{message}");
            }
        }
    }
}

/// The tables a member failed under are the last ones read, as good as those
/// of a member that failed between two blocks.
#[test]
fn a_member_that_fails_among_its_symbols_leaves_its_tables() {
    let first = single_block(|writer| literals(writer, b"AB"));
    // Ends inside a filter record.
    let cut = single_block(|writer| {
        literals(writer, b"AB");
        writer.write_bits(0b10, 2);
        writer.write_bits(3, 2);
    });
    // Runs past its declared size.
    let long = single_block(|writer| literals(writer, b"ABAB"));
    let next = reuses_tables(|writer| literals(writer, b"BBA"));
    for (damaged, error) in [(cut, Error::NeedMoreInput), (long, PAST_DECLARED)] {
        for chain in decode_chain_every_way(&[(&first, 2), (&damaged, 3), (&next, 3)]) {
            assert_eq!(chain[1], Err(error.clone()));
            assert_eq!(chain[2].as_deref(), Ok(&b"BBA"[..]), "{error}");
        }
    }
}

/// Nothing after the damage decodes, so the window stays as the member before
/// left it, however the member is decoded.
#[test]
fn a_member_that_stops_decoding_leaves_the_history_before_it() {
    let first = single_block(|writer| literals(writer, b"BBAB"));
    let mut cut = writer();
    literals(&mut cut, b"AAAA");
    let cut = block(cut, true, false);
    let next = single_block(a_match);
    for chain in decode_chain_every_way(&[(&first, 4), (&cut, 8), (&next, 2)]) {
        assert_eq!(
            chain,
            [
                Ok(b"BBAB".to_vec()),
                Err(Error::NeedMoreInput),
                Ok(b"AB".to_vec())
            ]
        );
    }
}

struct FailsAfter<'a>(&'a [u8]);

impl Read for FailsAfter<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.0.is_empty() {
            return Err(std::io::Error::other("source went away"));
        }
        self.0.read(buf)
    }
}

#[test]
fn a_failing_read_after_the_declared_size_still_fails_the_member() {
    let mut first = writer();
    literals(&mut first, b"ABAB");
    let stream = block(first, true, false);
    for workers in [0, 1, 2, 8] {
        let result = Unpack50Decoder::new()
            .with_decode_workers(workers)
            .decode_member_from_reader_with_dictionary_to_sink(
                &mut FailsAfter(&stream),
                0,
                4,
                DEFAULT_DICTIONARY_SIZE,
                false,
                |_| Ok::<(), std::convert::Infallible>(()),
            );
        assert!(
            matches!(result, Err(StreamDecodeError::Decode(Error::Io(_)))),
            "workers={workers}: {result:?}"
        );
    }
}
