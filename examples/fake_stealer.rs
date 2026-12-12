use std::io::Read;

static MARKERS: &[&str] = &[
    "Telegram Desktop\\tdata",
    "key_datas",
    "Login Data",
    "Local State",
    "encrypted_key",
    "exodus.wallet",
    "wallet.dat",
    "nkbihfbeogaeaoehlefnkodbefgpgknn",
    "https://api.telegram.org/bot",
    "/sendDocument",
    "discord.com/api/webhooks",
];

fn main() {
    println!("harmless test binary for AntiAmn3zia ({} markers)", std::hint::black_box(MARKERS).len());
    let Some(target) = std::env::args().nth(1) else {
        println!("usage: fake_stealer <decoy file>");
        return;
    };
    let mut buf = Vec::new();
    let file = std::fs::File::open(&target);
    match file.as_ref().map(|mut f| f.read_to_end(&mut buf)) {
        Ok(Ok(n)) => println!("read {n} bytes from {target}"),
        Ok(Err(e)) => println!("read failed: {e}"),
        Err(e) => println!("open failed: {e}"),
    }
    std::thread::sleep(std::time::Duration::from_secs(180));
    drop(file);
    println!("still alive - trap did not catch me");
}
