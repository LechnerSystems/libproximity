//! HMAC_DRBG with SHA-256 per NIST SP 800-90A Rev. 1, section 10.1.2, seeded from the operating system.
//!
//! Every output is preceded by a reseed with 256 fresh bits (prediction resistance, section 9.3.3).

use crate::Error;
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use std::cell::RefCell;
use zeroize::{Zeroize, Zeroizing};

const PERSONALIZATION: &[u8] = b"libproximity/v1/drbg";

/// Internal state (Key, V). There is no reseed counter because no output is made without a reseed.
struct HmacDrbg {
    k: [u8; 32],
    v: [u8; 32],
}

impl Drop for HmacDrbg {
    fn drop(&mut self) {
        self.k.zeroize();
        self.v.zeroize();
    }
}

/// Key = 0x00 ... 00 and V = 0x01 ... 01, the values that section 10.1.2.3 prescribes before the first
/// update. They are public constants of the standard and never serve as a key on their own: `instantiate`
/// mixes entropy, nonce and personalization into them before the generator returns any output. The CodeQL
/// model in `.github/codeql/extensions` records this, so code scanning does not report them as a key.
fn initial_state() -> HmacDrbg {
    HmacDrbg {
        k: [0x00; 32],
        v: [0x01; 32],
    }
}

impl HmacDrbg {
    /// HMAC_DRBG_Instantiate_algorithm.
    fn instantiate(entropy: &[u8], nonce: &[u8], personalization: &[u8]) -> HmacDrbg {
        let mut drbg = initial_state();
        drbg.update(&[entropy, nonce, personalization]);
        drbg
    }

    /// HMAC_DRBG_Update with the concatenation of `provided`.
    fn update(&mut self, provided: &[&[u8]]) {
        let empty = provided.iter().all(|part| part.is_empty());
        for round in [0x00u8, 0x01] {
            let mut mac = self.mac();
            mac.update(&self.v);
            mac.update(&[round]);
            provided.iter().for_each(|part| mac.update(part));
            self.k = mac.finalize().into_bytes().into();
            self.next_v();
            if empty {
                break;
            }
        }
    }

    /// HMAC_DRBG_Reseed_algorithm.
    fn reseed(&mut self, entropy: &[u8], additional: &[u8]) {
        self.update(&[entropy, additional]);
    }

    /// HMAC_DRBG_Generate_algorithm without additional input.
    fn generate(&mut self, out: &mut [u8]) {
        for chunk in out.chunks_mut(32) {
            self.next_v();
            chunk.copy_from_slice(&self.v[..chunk.len()]);
        }
        self.update(&[]);
    }

    fn next_v(&mut self) {
        let mut mac = self.mac();
        mac.update(&self.v);
        self.v = mac.finalize().into_bytes().into();
    }

    fn mac(&self) -> Hmac<Sha256> {
        // HMAC accepts keys of any length, so this cannot fail.
        <Hmac<Sha256> as KeyInit>::new_from_slice(&self.k).expect("HMAC key of any length")
    }
}

thread_local! {
    /// One generator per thread, tagged with the process it was set up in. Erased when the thread ends.
    static DRBG: RefCell<Option<(u32, HmacDrbg)>> = const { RefCell::new(None) };
}

/// A forked child must not continue with the parent's state.
fn process_id() -> u32 {
    #[cfg(not(target_family = "wasm"))]
    return std::process::id();
    #[cfg(target_family = "wasm")]
    return 0;
}

/// Fills `out` with random bytes at 256 bits of security strength. At most 64 bytes per call are needed.
pub(crate) fn fill(out: &mut [u8]) -> Result<(), Error> {
    debug_assert!(
        out.len() <= 65_536,
        "SP 800-90A limits one request to 2^19 bits"
    );
    let os = |buf: &mut [u8]| getrandom::fill(buf).map_err(|_| Error::RandomFailure);
    DRBG.with(|cell| {
        let mut slot = cell.borrow_mut();
        let pid = process_id();
        if slot.as_ref().is_none_or(|(owner, _)| *owner != pid) {
            // 256 bits of entropy and a 128 bit nonce.
            let mut seed = Zeroizing::new([0u8; 48]);
            os(&mut seed[..])?;
            *slot = Some((
                pid,
                HmacDrbg::instantiate(&seed[..32], &seed[32..], PERSONALIZATION),
            ));
        }
        let Some((_, drbg)) = slot.as_mut() else {
            return Err(Error::RandomFailure);
        };
        let mut entropy = Zeroizing::new([0u8; 32]);
        os(&mut entropy[..])?;
        drbg.reseed(&entropy[..], &[]);
        drbg.generate(out);
        Ok(())
    })
}

/// Random bytes in an array that is erased when dropped.
pub(crate) fn bytes<const N: usize>() -> Result<Zeroizing<[u8; N]>, Error> {
    let mut out = Zeroizing::new([0u8; N]);
    fill(&mut out[..])?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::super::hex;
    use super::*;

    /// NIST CAVS 14.3, HMAC_DRBG SHA-256, no reseed, no personalization, no additional input, count 0.
    #[test]
    fn cavs_no_reseed() {
        let mut drbg = HmacDrbg::instantiate(
            &hex("ca851911349384bffe89de1cbdc46e6831e44d34a4fb935ee285dd14b71a7488"),
            &hex("659ba96c601dc69fc902940805ec0ca8"),
            &[],
        );
        let mut out = [0u8; 128];
        drbg.generate(&mut out);
        drbg.generate(&mut out);
        assert_eq!(
            out.to_vec(),
            hex(
                "e528e9abf2dece54d47c7e75e5fe302149f817ea9fb4bee6f4199697d04d5b89d54fbb978a15b5c443c9ec21036d2460b6f73ebad0dc2aba6e624abf07745bc107694bb7547bb0995f70de25d6b29e2d3011bb19d27676c07162c8b5ccde0668961df86803482cb37ed6d5c0bb8d50cf1f50d476aa0458bdaba806f48be9dcb8"
            )
        );
    }

    /// NIST CAVS 14.3, HMAC_DRBG SHA-256 with prediction resistance: the way `fill` uses the generator.
    /// Entropy stream: 32 bytes entropy, 16 bytes nonce, then 32 bytes for each of the two reseeds.
    #[test]
    fn cavs_prediction_resistance() {
        let cases = [
            (
                "9969e54b4703ff31785b879a7e5c0eae0d3e309559e9fe96b0676d49d591ea4d07d20d46d064757d3023cac2376127abc60f2999100f738c10f74792676a3fc4a262d13721798046e29a295181569f54c11d4524c9071bd3096015fcf7bc24a607f22fa065c937658a2a77a8699089f4",
                ["", ""],
                "abc015856094803a938dffd20da94843870ef935b82cfec17706b8f551b8385044235dd44b599f94b39be78dd476e0cf11309c995a7334e0a78b37bc9586235086fa3b637ba91cf8fb65efa22a589c137531aa7b2d4e2607aac27292b01c698e6e01ae679eb87c01a89c7422d4372d6d754ababb4bf896fcb1cd09d692d0283f",
            ),
            (
                "2cad88b2b6a06e703de46185ccb2ddcf5e0ee030995ebdf95cc4fbc38441f17f32310770e04172c0cf91f6590cce44a4448bfbc5ce9e3b9da3e9642daecd994dfe373e75253e8eb585141224eca7ad7bafb57f69799c0b892b3015990e133698d543aa87829ace868e4a5e9525d62357",
                [
                    "ef6da5e6530e0d621749ab192e06327e995c3ac0c3963ab8c8cd2df2839ab5df",
                    "44278b31ed853f0a510bd14650ac4b4971d8b426799a43511d016be68dedbb8d",
                ],
                "4c7dfbe509dc5a3ac26998723c6a44cad20b197fc86117c778d1568ab828923862885e97198f77a1cb45113f5d78726a0f120aec94afc45f57c8dcc1cb092b343480012858ef5bc559f57023442209326ec4a54d91ca3a77dfdf9e75f117cef50e6fd2dc9af6ddce8e6515b4a97357a97b6cd274f68a042fa41bbd7b7261b034",
            ),
        ];
        for (entropy, additional, expected) in cases {
            let entropy = hex(entropy);
            assert_eq!(entropy.len(), 112);
            let mut drbg = HmacDrbg::instantiate(&entropy[..32], &entropy[32..48], &[]);
            let mut out = [0u8; 128];
            for (round, add) in additional.iter().enumerate() {
                drbg.reseed(&entropy[48 + 32 * round..80 + 32 * round], &hex(add));
                drbg.generate(&mut out);
            }
            assert_eq!(out.to_vec(), hex(expected));
        }
    }

    #[test]
    fn outputs_differ_and_fill_any_length() {
        let a = bytes::<64>().unwrap();
        let b = bytes::<64>().unwrap();
        assert_ne!(*a, *b);
        let mut odd = [0u8; 45];
        fill(&mut odd).unwrap();
        assert_ne!(odd, [0u8; 45]);
    }
}
