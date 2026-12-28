#![forbid(unsafe_code)]

use std::hint::black_box;
use std::io::{self, Cursor};
use std::time::{Duration, Instant};

use fixture_mask::{Action, Audit, Masker, Policy, Rule};

fn measure(label: &str, mut run: impl FnMut() -> Audit) {
    let records = run().processed_records;
    assert_eq!(records, 50_000);
    let start = Instant::now();
    let mut iterations = 0;
    while start.elapsed() < Duration::from_millis(750) {
        black_box(run());
        iterations += 1;
    }
    let elapsed = start.elapsed().as_secs_f64();
    println!(
        "{label}: {:.0} records/s ({iterations} iterations)",
        records as f64 * f64::from(iterations) / elapsed
    );
}

fn main() {
    let mask = Masker::new(
        Policy::new([
            Rule::new("/key", Action::pseudonymize("accounts")),
            Rule::new("/ref", Action::pseudonymize("accounts")),
        ])
        .unwrap(),
        [37; 32],
    );
    let mut ndjson = String::new();
    let mut csv = String::from("key,ref,visible\n");
    use std::fmt::Write;
    for i in 0..50_000 {
        let id = i % 2_500;
        writeln!(
            ndjson,
            r#"{{"key":"id-{id}","ref":"id-{id}","visible":"ملف"}}"#
        )
        .unwrap();
        writeln!(csv, "id-{id},id-{id},ملف").unwrap();
    }
    measure("NDJSON", || {
        mask.mask_ndjson(Cursor::new(black_box(ndjson.as_bytes())), io::sink())
            .unwrap()
    });
    measure("CSV", || {
        mask.mask_csv(black_box(csv.as_bytes()), io::sink())
            .unwrap()
    });
}
