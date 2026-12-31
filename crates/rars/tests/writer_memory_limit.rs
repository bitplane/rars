#![cfg(feature = "write")]

use crate::scratch;
use rars::{ArchiveReader, ArchiveVersion, Builder, Error, ErrorKind, WriterResources};
use std::io::Write;
use std::sync::atomic::{AtomicBool, Ordering};

const MIB: u64 = 1024 * 1024;

struct Refuse;

impl Write for Refuse {
    fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
        Err(std::io::ErrorKind::PermissionDenied.into())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[derive(Default)]
struct CancelAtEmission(AtomicBool);

impl rars::WriteProgress for CancelAtEmission {
    fn report(&self, event: rars::WriteProgressEvent<'_>) {
        if matches!(
            event,
            rars::WriteProgressEvent::OperationStarted {
                operation: rars::WriteOperation::Emission,
                ..
            }
        ) {
            self.0.store(true, Ordering::Relaxed);
        }
    }
    fn is_cancelled(&self) -> bool {
        self.0.load(Ordering::Relaxed)
    }
}

/// A limit with room for the write leaves the archive as it was, one without
/// refuses before writing anything, and a write that fails or is cancelled
/// gives back all it held.
#[test]
fn a_ceiling_keeps_the_archive_and_survives_failed_writes() {
    let root = scratch::case("writer-memory-limit");
    for target in [ArchiveVersion::Rar50, ArchiveVersion::Rar70] {
        for (store, solid, recovery) in [
            (true, false, false),
            (false, false, false),
            (false, true, false),
            (true, false, true),
            (false, true, true),
        ]
        .into_iter()
        // Recovery rows need the recovery feature.
        .filter(|&(_, _, recovery)| cfg!(feature = "recovery") || !recovery)
        {
            let mut builder = Builder::new(target)
                .store(store)
                .solid(solid)
                .comment(Some(vec![b'c'; 4096]))
                .archive_metadata(None, false, true)
                .unwrap()
                .recovery_percent(recovery.then_some(10));
            for index in 0..8 {
                builder
                    .add_bytes(
                        format!("member-{index}").into_bytes(),
                        b"test data ".repeat(512),
                        None,
                        None,
                    )
                    .unwrap();
            }
            let base = WriterResources::default().with_temp_dir(&*root);
            let mut expected = Vec::new();
            builder.write_to(&mut expected, &base, None).unwrap();

            let mut output = Vec::new();
            let error = builder
                .write_to(&mut output, &base.clone().with_memory_limit(0), None)
                .unwrap_err();
            assert_eq!(error.kind(), ErrorKind::ResourceLimit);
            assert_eq!(error.limit_detail().unwrap().limit, 0);
            assert!(output.is_empty());

            let limited = base.with_memory_limit(256 * MIB);
            for _ in 0..2 {
                let failed = builder.write_to(&mut Refuse, &limited, None).unwrap_err();
                assert_eq!(failed.kind(), ErrorKind::Io);
                let cancelled = builder
                    .write_to(
                        &mut Vec::new(),
                        &limited,
                        Some(&CancelAtEmission::default()),
                    )
                    .unwrap_err();
                assert_eq!(cancelled.kind(), ErrorKind::Cancelled);
                assert_eq!(limited.managed_memory_in_use(), 0);

                output.clear();
                builder.write_to(&mut output, &limited, None).unwrap();
                assert_eq!(
                    output, expected,
                    "{target:?}, store={store}, solid={solid}, recovery={recovery}"
                );
                ArchiveReader::read(&output).unwrap().test(None).unwrap();
            }
            assert_eq!(limited.managed_memory_in_use(), 0);
            assert_eq!(std::fs::read_dir(&root).unwrap().count(), 0);
        }
    }
}

#[test]
fn recovery_io_bridge_preserves_resource_error_context() {
    let expected = Error::LimitExceeded(
        rars::LimitDetail::new(rars::LimitKind::Memory, 10, 12).with_dictionary_size(0),
    )
    .at_entry(b"\xff".to_vec(), "writing");
    let recovery = rars::recovery::rar5::Error::from(std::io::Error::other(expected.clone()));
    assert_eq!(Error::from(recovery), expected);
}
