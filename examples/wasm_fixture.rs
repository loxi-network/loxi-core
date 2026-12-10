#[path = "../fixtures/v1.rs"]
#[allow(dead_code)]
mod fixture_data;
use std::sync::OnceLock;
fn vectors() -> &'static Vec<Vec<u8>> {
    static V: OnceLock<Vec<Vec<u8>>> = OnceLock::new();
    V.get_or_init(fixture_data::fixture_vectors)
}
fn hashes() -> &'static Vec<loxi_core::Digest> {
    static H: OnceLock<Vec<loxi_core::Digest>> = OnceLock::new();
    H.get_or_init(fixture_data::fixture_hashes)
}
#[no_mangle]
pub extern "C" fn fixture_count() -> u32 {
    vectors().len() as u32
}
#[no_mangle]
pub extern "C" fn fixture_len(index: u32) -> u32 {
    vectors().get(index as usize).map_or(0, |b| b.len() as u32)
}
#[no_mangle]
pub extern "C" fn fixture_byte(index: u32, offset: u32) -> u32 {
    vectors()
        .get(index as usize)
        .and_then(|b| b.get(offset as usize))
        .copied()
        .map_or(256, u32::from)
}
#[no_mangle]
pub extern "C" fn fixture_word(index: u32) -> u32 {
    let i = index as usize;
    let offset = (i % 8) * 4;
    hashes().get(i / 8).map_or(0, |h| {
        u32::from_be_bytes(h.0[offset..offset + 4].try_into().unwrap())
    })
}
#[no_mangle]
pub extern "C" fn negative_fixture_count() -> u32 {
    fixture_data::NEGATIVE_COUNT as u32
}
#[no_mangle]
pub extern "C" fn negative_fixture(index: u32) -> u32 {
    fixture_data::negative_canon_cases()
        .get(index as usize)
        .copied()
        .unwrap_or(false) as u32
}
