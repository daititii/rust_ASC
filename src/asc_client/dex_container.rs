// Auth: MG1937
// Strict 1:1 translation from Python dex_container.py

const _DEX_HEADER_MIN_SIZE: usize = 0x70;
const _DEX041_MAGIC: &[u8] = b"dex\n041\x00";

fn _u32_from(buf: &[u8], off: usize) -> Option<u32> {
    let bytes = buf.get(off..off.checked_add(4)?)?;
    Some(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

/// Check whether data is a DEX041 container
pub fn is_dex041_container(data: &[u8]) -> bool {
    data.len() >= _DEX_HEADER_MIN_SIZE && data[..8] == *_DEX041_MAGIC
}

/// Get offsets of all logical DEX entries in a DEX041 container
pub fn dex041_logical_offsets(data: &[u8]) -> Vec<usize> {
    if !is_dex041_container(data) {
        return vec![0];
    }
    let mut offsets = Vec::new();
    let mut off: usize = 0;
    let data_len = data.len();
    while off.checked_add(_DEX_HEADER_MIN_SIZE).is_some_and(|end| end <= data_len)
        && data[off..off + 8] == *_DEX041_MAGIC
    {
        let Some(file_size) = _u32_from(data, off + 0x20).map(|v| v as usize) else {
            break;
        };
        let Some(next_off) = off.checked_add(file_size) else {
            break;
        };
        if file_size < _DEX_HEADER_MIN_SIZE || next_off > data_len {
            break;
        }
        offsets.push(off);
        off = next_off;
    }
    if offsets.is_empty() {
        vec![0]
    } else {
        offsets
    }
}

/// Normalize a logical DEX from a DEX041 container (copy header to file start)
pub fn normalize_dex041_logical(data: &[u8], header_off: usize) -> Vec<u8> {
    if header_off == 0 {
        return data.to_vec();
    }
    let header_size = _u32_from(data, header_off + 0x24)
        .map(|v| v as usize)
        .unwrap_or(_DEX_HEADER_MIN_SIZE);
    let header_size = if header_size < _DEX_HEADER_MIN_SIZE
        || header_off
            .checked_add(header_size)
            .is_none_or(|end| end > data.len())
    {
        _DEX_HEADER_MIN_SIZE
    } else {
        header_size
    };
    let mut out = data.to_vec();
    out[..header_size].copy_from_slice(&data[header_off..header_off + header_size]);
    out
}

/// Iterate all logical DEX buffers in a DEX041 container
pub fn iter_logical_dex_buffers(name: &str, data: &[u8]) -> Vec<(String, Vec<u8>)> {
    let offsets = dex041_logical_offsets(data);
    if offsets.len() <= 1 {
        return vec![(name.to_string(), data.to_vec())];
    }
    let mut result = Vec::with_capacity(offsets.len());
    for (idx, &header_off) in offsets.iter().enumerate() {
        let logical_name = format!("{}!classes{}.dex", name, idx + 1);
        result.push((logical_name, normalize_dex041_logical(data, header_off)));
    }
    result
}

pub fn into_logical_dex_buffers(name: &str, data: Vec<u8>) -> Vec<(String, Vec<u8>)> {
    let offsets = dex041_logical_offsets(&data);
    if offsets.len() <= 1 {
        return vec![(name.to_string(), data)];
    }
    let mut result = Vec::with_capacity(offsets.len());
    for (idx, &header_off) in offsets.iter().enumerate() {
        let logical_name = format!("{}!classes{}.dex", name, idx + 1);
        result.push((logical_name, normalize_dex041_logical(&data, header_off)));
    }
    result
}