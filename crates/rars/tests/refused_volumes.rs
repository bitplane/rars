#![cfg(feature = "write")]

use crate::data::half_noise;
use crate::reading;
use rars::{Archive, ArchiveVersion, Builder, ErrorKind, ExtractionErrorAction};

#[test]
fn another_members_volumes_are_not_passed_over_in_silence() {
    // Before RAR 2.9 no volume says which one it is, so nothing tells that one is absent.
    let mut builder = Builder::new(ArchiveVersion::Rar20)
        .store(true)
        .volume_size(Some(2048));
    for (name, len) in [("split", 9_001), ("next", 9_002), ("after", 200)] {
        let data = half_noise(len, 0x9e37_79b9, b"text ");
        builder.add_bytes(name.into(), data, None, None).unwrap();
    }
    let volumes = builder.build_volumes(None).unwrap();
    let end = volumes
        .iter()
        .position(|volume| {
            let volume = Archive::open(volume.clone()).unwrap();
            volume.get(b"next").unwrap().is_some()
        })
        .unwrap();
    // From here on "next" goes on through a volume, or ends in one.
    for absent in [end..end + 1, end..volumes.len() - 1] {
        let mut volumes = volumes.clone();
        volumes.drain(absent);
        let first = volumes.remove(0);
        let error = Archive::open(first)
            .unwrap()
            .arriving(volumes.into_iter().map(|volume| Ok(volume.into())))
            .with(|options| options.on_member_error(&|_, _| Ok(ExtractionErrorAction::Continue)))
            .extract_to(reading::writers(|_| Ok(Box::new(std::io::sink()))))
            .unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidArchive, "{error}");
    }
}
