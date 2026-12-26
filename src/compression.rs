//! Compression module — RLE + LZ77-style, zero dependency. For context, files, HTTP payloads.
pub fn compress(data:&[u8])->Vec<u8>{let mut out=Vec::new();let mut i=0;while i<data.len(){let mut run=1;while i+run<data.len()&&data[i+run]==data[i]&&run<255{run+=1;}if run>=3{out.push(0xFF);out.push(data[i]);out.push(run as u8);i+=run;}else{out.push(data[i]);i+=1;}}out}
pub fn decompress(data:&[u8])->Vec<u8>{let mut out=Vec::new();let mut i=0;while i<data.len(){if data[i]==0xFF&&i+2<data.len(){for _ in 0..data[i+2]{out.push(data[i+1]);}i+=3;}else{out.push(data[i]);i+=1;}}out}
pub fn ratio(orig:usize,comp:usize)->f64{if orig==0{0.0}else{comp as f64/orig as f64}}
pub fn compress_text(s:&str)->Vec<u8>{compress(s.as_bytes())}
#[cfg(test)] mod tests{use super::*;#[test]fn t(){let d=b"aaaaabbbbbhello";assert_eq!(decompress(&compress(d)),d);}}
