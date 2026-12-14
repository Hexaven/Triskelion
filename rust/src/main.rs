fn main() {
    run_192();
    run_384();
}

fn run_192() {
    let key: [u8; triskelion::KEY_SIZE] = std::array::from_fn(|index| index as u8);
    let nonce: [u8; triskelion::NONCE_SIZE] = std::array::from_fn(|index| 15 - index as u8);
    let associated_data = b"header:triskelion-192";
    let plaintext = b"Triskelion-192 Duplex Sponge AEAD test vector!";

    let (ciphertext, tag) = triskelion::encrypt(&key, &nonce, associated_data, plaintext)
        .expect("fixed input lengths are valid");
    let recovered = triskelion::decrypt(&key, &nonce, associated_data, &ciphertext, &tag)
        .expect("generated tag authenticates");

    assert_eq!(recovered, plaintext);
    println!("Triskelion-192 Rust self-test passed");
    println!("ciphertext: {}", hex(&ciphertext));
    println!("tag:        {}", hex(&tag));
}

fn run_384() {
    let key: [u8; triskelion::triskelion384::KEY_SIZE] = std::array::from_fn(|index| index as u8);
    let nonce: [u8; triskelion::triskelion384::NONCE_SIZE] =
        std::array::from_fn(|index| 15 - index as u8);
    let associated_data = b"header:triskelion-384";
    let plaintext = b"Triskelion-384 exploratory AEAD test vector!";

    let (ciphertext, tag) =
        triskelion::triskelion384::encrypt(&key, &nonce, associated_data, plaintext)
            .expect("fixed input lengths are valid");
    let recovered =
        triskelion::triskelion384::decrypt(&key, &nonce, associated_data, &ciphertext, &tag)
            .expect("generated tag authenticates");

    assert_eq!(recovered, plaintext);
    println!("Triskelion-384 Rust self-test passed");
    println!("ciphertext: {}", hex(&ciphertext));
    println!("tag:        {}", hex(&tag));
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}
