#![forbid(unsafe_code)]

use fixture_mask::{Action, Masker, Policy, Rule};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let policy = Policy::new([
        Rule::new("/id", Action::pseudonymize("accounts")),
        Rule::new("/account", Action::pseudonymize("accounts")),
        Rule::new("/note", Action::Redact),
    ])?;
    // Only suitable for this synthetic example.
    let mask = Masker::new(policy, [0x42; 32]);
    let mut accounts = Vec::new();
    mask.mask_csv(b"id,region\ndemo-account,west\n".as_slice(), &mut accounts)?;
    let mut orders = Vec::new();
    let audit = mask.mask_json(
        br#"{"account":"demo-account","note":"private note","total":42}"#.as_slice(),
        &mut orders,
    )?;
    println!("{}", String::from_utf8(accounts)?);
    println!("{}", String::from_utf8(orders)?);
    println!("{}", serde_json::to_string_pretty(&audit)?);
    Ok(())
}
