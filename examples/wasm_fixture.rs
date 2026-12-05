#[path = "../fixtures/v1.rs"]
mod v1;

// WASM host reads one 32-bit digest word per call. No pointers or JS glue.
#[no_mangle]
pub extern "C" fn fixture_word(index: u32) -> u32 {
    let i = index as usize;
    if i >= 64 {
        return 0;
    }
    let hashes = v1::fixture_hashes();
    let offset = (i % 8) * 4;
    u32::from_be_bytes(hashes[i / 8].0[offset..offset + 4].try_into().unwrap())
}

#[no_mangle]
pub extern "C" fn negative_fixture_count() -> u32 {
    v1::NEGATIVE_COUNT as u32
}

#[no_mangle]
pub extern "C" fn negative_fixture(index: u32) -> u32 {
    v1::negative_canon_cases()
        .get(index as usize)
        .copied()
        .unwrap_or(false) as u32
}
