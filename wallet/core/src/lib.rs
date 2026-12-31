//! WebAssembly core of the SHRINCSnet Waystone wallet, for the browser wallet and the MCP server.
//!
//! The keys, signatures, script trees and spend rules come from `bdk_wayscript` in
//! shrincsnet/bdk-dev. [`wallet`] has the keys and transactions of a single-address wallet, and
//! this file adapts it to JavaScript:
//!
//! * the page fetches chain data from the explorer and hands it over with [`WalletCore::apply`];
//! * a spend is built with [`WalletCore::build`] and signed with [`WalletCore::sign`], which only
//!   ever uses SHRINCS counters that the page has **already reserved and durably recorded**. It
//!   never picks a counter itself, so a crash or a second tab cannot make it reuse one.

pub mod wallet;

use serde::Serialize;
use wasm_bindgen::prelude::*;

use wallet::{ChainData, Secrets, Wallet};

type Result<T> = core::result::Result<T, JsError>;

fn err(e: impl core::fmt::Display) -> JsError {
    JsError::new(&e.to_string())
}

fn to_js<T: Serialize>(value: &T) -> Result<JsValue> {
    value
        .serialize(&serde_wasm_bindgen::Serializer::json_compatible())
        .map_err(err)
}

/// Makes the secrets of a new wallet from fresh randomness of the caller
/// (`crypto.getRandomValues`): 48 bytes for the SHRINCS seed, 66 for the P-521 key and, for the
/// `*_secp256k1` kinds, 32 for the secp256k1 key.
///
/// `depth` is the depth of the unbalanced SHRINCS tree, at least 1: the key has `depth + 1`
/// stateful signatures before it falls back to stateless ones.
#[wasm_bindgen(js_name = newSecrets)]
pub fn new_secrets(
    kind: &str,
    depth: u8,
    shrincs_seed: &[u8],
    p521_seed: &[u8],
    secp256k1_seed: Option<Vec<u8>>,
) -> Result<JsValue> {
    let secrets = Secrets::new(kind, depth, shrincs_seed, p521_seed, secp256k1_seed.as_deref());
    to_js(&secrets.map_err(err)?)
}

/// The size of a SHRINCS signature at a counter, or of a stateless one without a counter.
#[wasm_bindgen(js_name = shrincsSignatureSize)]
pub fn shrincs_signature_size(structure_hex: &str, counter: Option<u64>) -> Result<usize> {
    wallet::shrincs_signature_size(structure_hex, counter).map_err(err)
}

/// A wallet with one address.
#[wasm_bindgen]
pub struct WalletCore(Wallet);

#[wasm_bindgen]
impl WalletCore {
    /// Opens a wallet from its secrets (the object returned by `newSecrets`).
    #[wasm_bindgen(constructor)]
    pub fn new(secrets: JsValue) -> Result<WalletCore> {
        let secrets: Secrets = serde_wasm_bindgen::from_value(secrets).map_err(err)?;
        Ok(WalletCore(Wallet::new(&secrets).map_err(err)?))
    }

    #[wasm_bindgen(js_name = keyInfo)]
    pub fn key_info(&self) -> Result<JsValue> {
        to_js(&self.0.key_info())
    }

    pub fn address(&self) -> String {
        self.0.address()
    }

    #[wasm_bindgen(js_name = scriptPubkeyHex)]
    pub fn script_pubkey_hex(&self) -> String {
        self.0.script_pubkey().to_hex_string()
    }

    /// Replaces the wallet's view of the chain: the tip and the full history of its address.
    pub fn apply(&mut self, data: JsValue) -> Result<()> {
        let data: ChainData = serde_wasm_bindgen::from_value(data).map_err(err)?;
        self.0.apply(&data).map_err(err)
    }

    pub fn tip(&self) -> u32 {
        self.0.tip()
    }

    pub fn balance(&self) -> Result<JsValue> {
        to_js(&self.0.balance())
    }

    pub fn transactions(&self) -> Result<JsValue> {
        to_js(&self.0.transactions())
    }

    pub fn utxos(&self) -> Result<JsValue> {
        to_js(&self.0.utxos())
    }

    #[wasm_bindgen(js_name = isValidAddress)]
    pub fn is_valid_address(address: &str) -> bool {
        wallet::parse_address(address).is_ok()
    }

    /// Builds an unsigned spend through the leaf `"pqc"` or `"ecc"`. With `drain`, `sats` is
    /// ignored and everything is sent. For `"pqc"`, `next_counter` is the next unused SHRINCS
    /// counter, or `undefined` if the key may only sign statelessly: the fee depends on it.
    pub fn build(
        &self,
        to: &str,
        sats: u64,
        drain: bool,
        fee_rate_sat_vb: f64,
        leaf: &str,
        next_counter: Option<u64>,
    ) -> Result<JsValue> {
        let amount = (!drain).then_some(sats);
        to_js(&self.0.build(to, amount, fee_rate_sat_vb, leaf, next_counter).map_err(err)?)
    }

    /// Signs a PSBT from `build`, and checks every input against the node's rules.
    ///
    /// For `"pqc"`, `reserved` holds the SHRINCS counters the caller has already recorded as used,
    /// one per input. Inputs without one get a stateless signature. `aux` is 32 fresh random bytes.
    pub fn sign(&self, psbt: &str, leaf: &str, reserved: Vec<u64>, aux: &[u8]) -> Result<JsValue> {
        let aux = aux.try_into().map_err(|_| err("aux must be 32 bytes"))?;
        to_js(&self.0.sign(psbt, leaf, &reserved, &aux).map_err(err)?)
    }
}
