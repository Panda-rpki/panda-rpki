// Small byte-vector helper used by resource interval tests.

fn increment_bytes(v: &[u8]) -> Vec<u8> {
    let mut out = v.to_vec();
    for i in (0..out.len()).rev() {
        if out[i] != 0xFF {
            out[i] += 1;
            out[i + 1..].fill(0);
            return out;
        }
    }
    vec![0u8; out.len()]
}
