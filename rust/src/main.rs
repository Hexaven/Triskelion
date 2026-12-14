fn main() {
    let key: [u8; triskelion192::KEY_SIZE] = std::array::from_fn(|index| index as u8);
    let nonce: [u8; triskelion192::NONCE_SIZE] = std::array::from_fn(|index| 15 - index as u8);
    let associated_data = b"header:triskelion-v3";
    let plaintext = b"Triskelion-192 v3 Duplex Sponge AEAD test vector!";

    let (ciphertext, tag) = triskelion192::encrypt(&key, &nonce, associated_data, plaintext)
        .expect("fixed input lengths are valid");
    let recovered = triskelion192::decrypt(&key, &nonce, associated_data, &ciphertext, &tag)
        .expect("generated tag authenticates");

    assert_eq!(recovered, plaintext);
    println!("Triskelion-192 Rust self-test passed");
    println!("ciphertext: {}", hex(&ciphertext));
    println!("tag:        {}", hex(&tag));
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}
