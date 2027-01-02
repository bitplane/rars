use criterion::{criterion_group, criterion_main, BatchSize, BenchmarkId, Criterion};
use rars::{Archive, ArchiveVersion, Builder};
use std::hint::black_box;

fn bench_member_lookup(c: &mut Criterion) {
    let mut group = c.benchmark_group("member_metadata_lookup");
    for count in [16, 1024] {
        let mut builder = Builder::new(ArchiveVersion::Rar50).store(true);
        for index in 0..count {
            builder
                .add_bytes(
                    format!("member-{index}").into_bytes(),
                    vec![0; 4],
                    None,
                    None,
                )
                .unwrap();
        }
        let bytes = builder.to_bytes().unwrap();
        let archive = Archive::open(bytes.clone()).unwrap();
        archive.members().unwrap();
        let last_name = format!("member-{}", count - 1).into_bytes();
        group.bench_with_input(BenchmarkId::new("get_name", count), &count, |b, _| {
            b.iter(|| black_box(archive.get(black_box(&last_name)).unwrap()))
        });
        // Listing is paid once and kept separate from repeated lookup.
        group.bench_with_input(BenchmarkId::new("list", count), &count, |b, _| {
            b.iter_batched(
                || Archive::open(bytes.clone()).unwrap(),
                |archive| black_box(archive.members().unwrap().len()),
                BatchSize::SmallInput,
            )
        });
    }
    group.finish();
}

criterion_group!(benches, bench_member_lookup);
criterion_main!(benches);
