use base64::{
    Engine,
    alphabet::Alphabet,
    engine::{GeneralPurpose, general_purpose::PAD},
};
use hmac::{Hmac, Mac};
use md5::Md5;
use serde::Serialize;
use sha1::{Digest, Sha1};

const ALPHABET: &str = "LVoJPiCN2R8G90yg+hmFHuacZ1OWMnrsSTXkYpUq/3dlbfKwv6xztjI7DeBE45QA";

fn words(s: &str) -> Vec<u32> {
    // Match the original script's character packing, including non-ASCII input.
    let mut out = Vec::new();
    for (i, c) in s.chars().enumerate() {
        if i % 4 == 0 {
            out.push(0);
        }
        out[i / 4] |= (c as u32) << (8 * (i % 4));
    }
    out
}

fn xencode(text: &str, key: &str) -> Vec<u8> {
    let mut v = words(text);
    v.push(text.chars().count() as u32);
    let mut k = words(key);
    k.resize(4, 0);
    let len = v.len();
    let mut z = v[len - 1];
    let mut sum = 0u32;
    for _ in 0..6 + 52 / len {
        sum = sum.wrapping_add(0x9e3779b9);
        let e = ((sum >> 2) & 3) as usize;
        for i in 0..len {
            let y = v[(i + 1) % len];
            let m = ((z >> 5) ^ (y << 2))
                .wrapping_add((y >> 3) ^ (z << 4) ^ sum ^ y)
                .wrapping_add(k[(i & 3) ^ e] ^ z);
            v[i] = v[i].wrapping_add(m);
            z = v[i];
        }
    }
    v.into_iter().flat_map(u32::to_le_bytes).collect()
}

// The portal includes the serialized field order in the signature.
#[derive(Serialize)]
pub struct Info<'a> {
    pub username: &'a str,
    pub password: &'a str,
    pub ip: &'a str,
    pub acid: &'a str,
    pub enc_ver: &'a str,
}

impl Info<'_> {
    pub fn sign(&self, token: &str, n: &str, kind: &str) -> (String, String, String) {
        let mac = Hmac::<Md5>::new_from_slice(token.as_bytes()).expect("HMAC key");
        let md5 = format!("{:x}", mac.finalize().into_bytes());
        let engine = GeneralPurpose::new(&Alphabet::new(ALPHABET).unwrap(), PAD);
        let payload = serde_json::to_string(self).unwrap();
        let info = format!("{{SRBX1}}{}", engine.encode(xencode(&payload, token)));
        let mut sha = Sha1::new();
        for part in [self.username, &md5, self.acid, self.ip, n, kind, &info] {
            sha.update(token);
            sha.update(part);
        }
        (
            format!("{{MD5}}{md5}"),
            info,
            format!("{:x}", sha.finalize()),
        )
    }
}

#[test]
fn matches_python_login_vector() {
    let info = Info {
        username: "abc",
        password: "demo",
        ip: "10.1.2.3",
        acid: "1",
        enc_ver: "srun_bx1",
    };
    let (md5, _, checksum) = info.sign("token", "200", "1");
    assert_eq!(md5, "{MD5}93516cac17971af252b348b6719c16ad");
    assert_eq!(checksum, "de69b56846a62aeca5ce6376c93b59a119aadf84");
}
