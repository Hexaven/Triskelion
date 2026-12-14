fn main() {
    let mut state192 = [1, 2, 3];
    triskelion::forward(&mut state192, 12);

    let key = [0u8; triskelion::triskelion384::KEY_SIZE];
    let nonce = [1u8; triskelion::triskelion384::NONCE_SIZE];
    let (ciphertext, tag) =
        triskelion::triskelion384::encrypt(&key, &nonce, b"ad", b"payload").unwrap();
    let recovered =
        triskelion::triskelion384::decrypt(&key, &nonce, b"ad", &ciphertext, &tag).unwrap();
    assert_eq!(recovered, b"payload");
}
