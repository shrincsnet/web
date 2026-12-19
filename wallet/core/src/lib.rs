//! WebAssembly core of the SHRINCSnet browser wallet.
//!
//! Delving descriptors and signing come from `bdk_wallet` on shrincsnet/bdk-dev's `feat/p2mr`
//! branch. HashCover uses the same SHRINCS primitive and tapscript sighash helper with its own
//! leaf script, key version and context.
//!
//! * the page fetches chain data from the explorer and hands it over with [`WalletCore::apply`];
//! * a spend is built with [`WalletCore::build`] and signed with [`WalletCore::sign`]. For the
//!   PQC leaf, `sign` only ever uses SHRINCS counters that the page has **already reserved and
//!   durably recorded** (passed in as `reserved`). If it runs out, it signs statelessly. It never
//!   picks a counter itself, so a crash or a second tab cannot make it reuse one.

use std::collections::{BTreeMap, HashSet, VecDeque};
use std::str::FromStr;
use std::sync::Arc;

use bdk_wallet::bitcoin::absolute::LockTime;
use bdk_wallet::bitcoin::consensus::encode::{deserialize_hex, serialize_hex};
use bdk_wallet::bitcoin::hashes::Hash;
use bdk_wallet::bitcoin::opcodes::Opcode;
use bdk_wallet::bitcoin::script::Builder;
use bdk_wallet::bitcoin::secp256k1::{self, Keypair, Secp256k1, XOnlyPublicKey};
use bdk_wallet::bitcoin::sighash::Prevouts;
use bdk_wallet::bitcoin::taproot::{LeafVersion, TapLeafHash, TapNodeHash};
use bdk_wallet::bitcoin::transaction::Version;
use bdk_wallet::bitcoin::{
    Address, Amount, BlockHash, FeeRate, Network, OutPoint, Psbt, ScriptBuf, Sequence,
    TapSighashType, Transaction, TxIn, TxOut as BitcoinTxOut, Txid, Witness, WitnessProgram,
    WitnessVersion,
};
use bdk_wallet::chain::{BlockId, ChainPosition, CheckPoint, ConfirmationBlockTime, TxGraph, TxUpdate};
use bdk_wallet::chain::local_chain::LocalChain;
use bdk_wallet::p2mr::{self, MrLeafVersion, p521};
use bdk_wallet::shrincs::{self, KeyState, PublicKey, ShrincsSigner, StateStore, Structure};
use bdk_wallet::{KeychainKind, Update, Wallet};
use serde::{Deserialize, Serialize};
use wasm_bindgen::prelude::*;

const NETWORK: Network = Network::Signet;
const MAX_STANDARD_TX_WEIGHT: u64 = 400_000;

type Result<T> = core::result::Result<T, JsError>;

fn err(e: impl core::fmt::Display) -> JsError {
    JsError::new(&e.to_string())
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex(s: &str) -> Result<Vec<u8>> {
    if s.len() % 2 != 0 {
        return Err(err("odd-length hex"));
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).map_err(err))
        .collect()
}

fn to_js<T: Serialize>(value: &T) -> Result<JsValue> {
    value
        .serialize(&serde_wasm_bindgen::Serializer::json_compatible())
        .map_err(err)
}

// ---------------------------------------------------------------------------------------------
// Keys

/// The kinds of wallet, by their script trees and keys.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    /// `"pqc"`: leaves `shrincs(S)` and `p521(P)`.
    Pqc,
    /// `"hybrid"`: leaves `hybrid(S,P)` and `p521(P)`.
    Hybrid,
    /// `"pqc_secp256k1"`: leaves `shrincs(S)` and `p521(P,X)`.
    PqcSecp256k1,
    /// `"hybrid_secp256k1"`: leaves `hybrid(S,P,X)` and `p521(P,X)`.
    HybridSecp256k1,
    /// `"hashcover"`: one tapscript leaf of version `0xc0`, `<S> OP_CHECKSHRINCS`.
    HashCover,
}

impl Kind {
    fn parse(kind: &str) -> Result<Self> {
        Ok(match kind {
            "pqc" => Kind::Pqc,
            "hybrid" => Kind::Hybrid,
            "pqc_secp256k1" => Kind::PqcSecp256k1,
            "hybrid_secp256k1" => Kind::HybridSecp256k1,
            "hashcover" => Kind::HashCover,
            other => return Err(err(format!("unknown wallet kind {other}"))),
        })
    }

    fn is_hashcover(self) -> bool {
        self == Kind::HashCover
    }

    /// Whether the keys include a secp256k1 key (in the ECC leaf, and in a hybrid PQC leaf).
    fn has_secp256k1(self) -> bool {
        matches!(self, Kind::PqcSecp256k1 | Kind::HybridSecp256k1)
    }

    /// Whether the key of the PQC leaf is a hybrid key, which also needs the ECC keys.
    fn pqc_is_hybrid(self) -> bool {
        matches!(self, Kind::Hybrid | Kind::HybridSecp256k1)
    }
}

/// The secrets of a wallet. `kind` is `"pqc"` (leaves `shrincs(S)` and `p521(P)`), `"hybrid"`
/// (leaves `hybrid(S,P)` and `p521(P)`), `"pqc_secp256k1"` (leaves `shrincs(S)` and
/// `p521(P,X)`) or `"hybrid_secp256k1"` (leaves `hybrid(S,P,X)` and `p521(P,X)`), where `X` is
/// an x-only secp256k1 key.
#[derive(Serialize, Deserialize, Clone)]
pub struct Secrets {
    pub kind: String,
    /// 48-byte SHRINCS key generation seed, hex.
    pub shrincs_seed: String,
    /// The SHRINCS tree structure, 2 bytes, hex.
    pub structure: String,
    /// 66-byte P-521 secret key, hex.
    pub p521_secret: String,
    /// 32-byte secp256k1 secret key, hex: only for the `*_secp256k1` kinds. Absent from the
    /// secrets of the other kinds, so that secrets made before it existed still load.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secp256k1_secret: Option<String>,
}

struct Keys {
    kind: Kind,
    structure: Structure,
    shrincs_sk: shrincs::SecretKey,
    shrincs_pk: PublicKey,
    p521_sk: p521::SecretKey,
    secp256k1: Option<Keypair>,
}

fn secp256k1_keypair(secret: &[u8]) -> Result<Keypair> {
    let sk =
        secp256k1::SecretKey::from_slice(secret).map_err(|_| err("bad secp256k1 secret key"))?;
    Ok(Keypair::from_secret_key(&Secp256k1::signing_only(), &sk))
}

impl Keys {
    fn from_secrets(s: &Secrets) -> Result<Self> {
        let kind = Kind::parse(&s.kind)?;
        let seed: [u8; shrincs::scheme::SEED_SIZE] = unhex(&s.shrincs_seed)?
            .try_into()
            .map_err(|_| err("SHRINCS seed must be 48 bytes"))?;
        let structure_bytes: [u8; 2] = unhex(&s.structure)?
            .try_into()
            .map_err(|_| err("structure must be 2 bytes"))?;
        let structure = Structure::from_bytes(structure_bytes).map_err(err)?;
        // The SHRINCS BIP (0.2.0, bitcoin/bips#2407) rejects a depth-zero tree in key generation
        // and signing.
        if structure_bytes[1] == 0 {
            return Err(err("invalid FXMSS tree structure: depth must be at least 1"));
        }
        let (shrincs_sk, shrincs_pk) = shrincs::scheme::keygen(&seed, structure).map_err(err)?;
        let p521_sk = p521::SecretKey::from_slice(&unhex(&s.p521_secret)?).map_err(err)?;
        let secp256k1 = match (kind.has_secp256k1(), &s.secp256k1_secret) {
            (true, Some(secret)) => Some(secp256k1_keypair(&unhex(secret)?)?),
            (true, None) => {
                return Err(err(format!("a {} wallet needs a secp256k1 secret key", s.kind)));
            }
            (false, Some(_)) => {
                return Err(err(format!("a {} wallet has no secp256k1 key", s.kind)));
            }
            (false, None) => None,
        };
        Ok(Keys { kind, structure, shrincs_sk, shrincs_pk, p521_sk, secp256k1 })
    }

    fn secp256k1_pk(&self) -> Option<XOnlyPublicKey> {
        self.secp256k1.map(|k| k.x_only_public_key().0)
    }

    fn descriptor(&self) -> String {
        if self.kind.is_hashcover() {
            return format!(
                "p2mr(tapscript(0xc0, {} OP_CHECKSHRINCS))",
                hex(&self.shrincs_pk.to_bytes())
            );
        }
        let p521_pk = self.p521_sk.public_key();
        match (self.kind, self.secp256k1_pk()) {
            (Kind::Pqc, _) => p2mr::pqc_and_ecc_descriptor(&self.shrincs_pk, &p521_pk),
            (Kind::Hybrid, _) => p2mr::hybrid_and_ecc_descriptor(&self.shrincs_pk, &p521_pk),
            (Kind::PqcSecp256k1, Some(x)) => {
                p2mr::pqc_and_ecc_secp256k1_descriptor(&self.shrincs_pk, &p521_pk, &x)
            }
            (Kind::HybridSecp256k1, Some(x)) => {
                p2mr::hybrid_secp256k1_and_ecc_descriptor(&self.shrincs_pk, &p521_pk, &x)
            }
            (Kind::HashCover, _) => unreachable!("handled above"),
            (_, None) => unreachable!("checked by from_secrets"),
        }
    }

    /// The HashCover leaf script: `<48-byte SHRINCS key> OP_CHECKSHRINCS`.
    fn hashcover_script(&self) -> ScriptBuf {
        Builder::new()
            .push_slice(self.shrincs_pk.as_bytes())
            .push_opcode(Opcode::from(0xd2))
            .into_script()
    }

    fn hashcover_leaf_hash(&self) -> TapLeafHash {
        TapLeafHash::from_script(
            &self.hashcover_script(),
            LeafVersion::from_consensus(0xc0).expect("0xc0 is a future leaf version"),
        )
    }

    fn hashcover_control_block(&self) -> Vec<u8> {
        // A tree of a single leaf. HashCover runs a 0xc0 leaf at depth zero as tapscript.
        vec![0xc1]
    }

    fn hashcover_script_pubkey(&self) -> ScriptBuf {
        let root = TapNodeHash::from(self.hashcover_leaf_hash());
        let program = WitnessProgram::new(WitnessVersion::V2, root.as_byte_array())
            .expect("a 32-byte program is valid for witness version 2");
        ScriptBuf::new_witness_program(&program)
    }

    fn hashcover_address(&self) -> Address {
        let root = TapNodeHash::from(self.hashcover_leaf_hash());
        let program = WitnessProgram::new(WitnessVersion::V2, root.as_byte_array())
            .expect("a 32-byte program is valid for witness version 2");
        Address::from_witness_program(program, NETWORK)
    }
}

/// Makes the secrets of a new wallet from fresh randomness supplied by the page
/// (`crypto.getRandomValues`): 48 bytes for the SHRINCS seed, 64 bytes or more for the P-521
/// key and, for the `*_secp256k1` kinds only, 32 bytes for the secp256k1 secret key.
/// `depth` is the depth of the unbalanced SHRINCS tree, at least 1, so the key has `depth + 1`
/// stateful signatures before it falls back to stateless ones.
///
/// `secp256k1_seed` is optional so that callers of the four-argument form keep working; it is
/// required for the `*_secp256k1` kinds and ignored for the others.
#[wasm_bindgen(js_name = newSecrets)]
pub fn new_secrets(
    kind: &str,
    depth: u8,
    shrincs_seed: &[u8],
    p521_seed: &[u8],
    secp256k1_seed: Option<Vec<u8>>,
) -> Result<JsValue> {
    if shrincs_seed.len() != shrincs::scheme::SEED_SIZE || p521_seed.len() < 64 {
        return Err(err("not enough randomness"));
    }
    let secp256k1_secret = if Kind::parse(kind)?.has_secp256k1() {
        let seed = secp256k1_seed.unwrap_or_default();
        if seed.len() != 32 {
            return Err(err(format!("a {kind} wallet needs 32 bytes of secp256k1 randomness")));
        }
        secp256k1_keypair(&seed)?;
        Some(hex(&seed))
    } else {
        None
    };
    let structure = Structure::unbalanced(depth);
    let p521_sk = p521::SecretKey::from_seed(p521_seed);
    let secrets = Secrets {
        kind: kind.to_string(),
        shrincs_seed: hex(shrincs_seed),
        structure: hex(&structure.to_bytes()),
        p521_secret: hex(&p521_sk.to_bytes()),
        secp256k1_secret,
    };
    Keys::from_secrets(&secrets)?; // validate kind and keys
    to_js(&secrets)
}

/// Public facts about a wallet's keys.
#[derive(Serialize)]
struct KeyInfo {
    hashcover: bool,
    descriptor: String,
    address: String,
    shrincs_pubkey: String,
    p521_pubkey: Option<String>,
    /// The x-only secp256k1 key, hex, for the `*_secp256k1` kinds; `null` otherwise.
    secp256k1_pubkey: Option<String>,
    stateful_capacity: Option<u64>,
}

// ---------------------------------------------------------------------------------------------
// Chain data handed over by the page

#[derive(Deserialize)]
struct ChainData {
    tip: BlockRef,
    txs: Vec<TxData>,
}

#[derive(Deserialize, Clone)]
struct BlockRef {
    height: u32,
    hash: String,
}

#[derive(Deserialize)]
struct TxData {
    hex: String,
    /// Block of confirmation, with its time, if confirmed.
    block: Option<BlockRef>,
    block_time: Option<u64>,
    /// When the page first saw it unconfirmed (unix seconds).
    seen: Option<u64>,
    /// Broadcast by this browser, but absent from the current explorer snapshot.
    #[serde(default)]
    local_pending: bool,
    /// Outputs spent by this transaction that are not ours (for fee display).
    #[serde(default)]
    prevouts: Vec<PrevoutData>,
}

#[derive(Deserialize)]
struct PrevoutData {
    txid: String,
    vout: u32,
    value: u64,
    script_hex: String,
}

// ---------------------------------------------------------------------------------------------
// State store over counters the page has already reserved

/// A [`StateStore`] that hands out only counters the page reserved and recorded beforehand.
struct ReservedCounters {
    key: PublicKey,
    counters: VecDeque<u64>,
    used: Vec<u64>,
}

impl StateStore for ReservedCounters {
    type Error = &'static str;

    fn register(&mut self, _key: &PublicKey) -> core::result::Result<(), Self::Error> {
        Err("keys are registered by the page")
    }

    fn state(&self, key: &PublicKey) -> core::result::Result<Option<KeyState>, Self::Error> {
        Ok((*key == self.key).then(|| match self.counters.front() {
            Some(&c) => KeyState::Next(c),
            None => KeyState::Exhausted,
        }))
    }

    fn reserve(
        &mut self,
        key: &PublicKey,
        structure: Structure,
    ) -> core::result::Result<Option<u64>, Self::Error> {
        if *key != self.key {
            return Ok(None);
        }
        while let Some(c) = self.counters.pop_front() {
            if structure.leaf_position(c).is_some() {
                self.used.push(c);
                return Ok(Some(c));
            }
        }
        Ok(None) // stateless
    }

    fn mark_exhausted(&mut self, _key: &PublicKey) -> core::result::Result<(), Self::Error> {
        self.counters.clear();
        Ok(())
    }
}

// ---------------------------------------------------------------------------------------------
// The wallet

#[derive(Serialize)]
struct BalanceOut {
    confirmed: u64,
    pending: u64,
    total: u64,
}

#[derive(Serialize)]
struct TxOut {
    txid: String,
    received: u64,
    sent: u64,
    fee: Option<u64>,
    vsize: u64,
    height: Option<u32>,
    time: Option<u64>,
}

#[derive(Serialize)]
struct UtxoOut {
    outpoint: String,
    value: u64,
    height: Option<u32>,
}

#[derive(Serialize)]
struct Built {
    psbt: String,
    inputs: usize,
    amount: u64,
    fee: u64,
    fee_rate: f64,
    /// Estimated virtual size, from the witness the fee was budgeted for.
    est_vsize: u64,
}

#[derive(Serialize)]
struct SignedSig {
    input: usize,
    key: String,
    /// The size of the public key as pushed in the leaf script: 49, 115 or 147 bytes in the PQC
    /// leaf, 66 or 98 bytes in the ECC leaf.
    key_size: usize,
    size: usize,
    shrincs: Option<String>,
}

#[derive(Serialize)]
struct Signed {
    tx_hex: String,
    txid: String,
    vsize: u64,
    weight: u64,
    fee: u64,
    fee_rate: f64,
    signatures: Vec<SignedSig>,
    /// SHRINCS counters actually used (the rest of `reserved` stays burned).
    counters_used: Vec<u64>,
}

// ---------------------------------------------------------------------------------------------
// HashCover wallet

#[derive(Clone)]
struct HcUtxo {
    value: u64,
    height: Option<u32>,
}

#[derive(Default)]
struct HcWallet {
    utxos: BTreeMap<OutPoint, HcUtxo>,
    txs: Vec<TxOut>,
    tip: u32,
}

impl HcWallet {
    fn apply(&mut self, keys: &Keys, data: ChainData) -> Result<()> {
        let our_script = keys.hashcover_script_pubkey();
        let genesis = bdk_wallet::bitcoin::blockdata::constants::genesis_block(NETWORK).block_hash();
        let (checkpoint, update) = chain_update(data, genesis, true)?;
        let tip = checkpoint.block_id();
        let chain = LocalChain::from_tip(checkpoint).map_err(err)?;
        let mut graph = TxGraph::default();
        let _ = graph.apply_update(update);
        let mut utxos = BTreeMap::<OutPoint, HcUtxo>::new();
        let mut txs = Vec::new();
        for canonical in graph.list_ordered_canonical_txs(&chain, tip, Default::default()) {
            let tx = &canonical.tx_node.tx;
            let txid = canonical.tx_node.txid;
            let (height, time) = match canonical.chain_position {
                ChainPosition::Confirmed { anchor, .. } => {
                    (Some(anchor.block_id.height), Some(anchor.confirmation_time))
                }
                ChainPosition::Unconfirmed { last_seen, .. } => (None, last_seen),
            };
            let mature = !tx.is_coinbase() || height.is_some_and(|height| {
                tip.height.saturating_add(1).saturating_sub(height)
                    >= bdk_wallet::bitcoin::constants::COINBASE_MATURITY
            });
            let sent = tx.input.iter()
                .filter_map(|input| utxos.remove(&input.previous_output))
                .map(|out| out.value)
                .sum();
            let mut received = 0;
            for (vout, output) in tx.output.iter().enumerate() {
                if output.script_pubkey == our_script {
                    let value = output.value.to_sat();
                    received += value;
                    if mature {
                        utxos.insert(OutPoint { txid, vout: vout as u32 }, HcUtxo { value, height });
                    }
                }
            }
            if sent == 0 && received == 0 {
                continue;
            }
            txs.push(TxOut {
                txid: txid.to_string(),
                received,
                sent,
                fee: graph.calculate_fee(tx).ok().map(|fee| fee.to_sat()),
                vsize: tx.vsize() as u64,
                height,
                time,
            });
        }
        self.utxos = utxos;
        sort_transactions(&mut txs);
        self.txs = txs;
        self.tip = tip.height;
        Ok(())
    }

    fn balance(&self) -> BalanceOut {
        let mut confirmed = 0u64;
        let mut pending = 0u64;
        for utxo in self.utxos.values() {
            if utxo.height.is_some() {
                confirmed = confirmed.saturating_add(utxo.value);
            } else {
                pending = pending.saturating_add(utxo.value);
            }
        }
        BalanceOut { confirmed, pending, total: confirmed + pending }
    }

    fn utxos(&self) -> Vec<UtxoOut> {
        self.utxos
            .iter()
            .map(|(outpoint, utxo)| UtxoOut {
                outpoint: outpoint.to_string(),
                value: utxo.value,
                height: utxo.height,
            })
            .collect()
    }
}

fn sort_transactions(txs: &mut [TxOut]) {
    // Unconfirmed first, then newest first.
    txs.sort_by(|a, b| match (a.height, b.height) {
        (None, None) => b.time.cmp(&a.time),
        (None, Some(_)) => core::cmp::Ordering::Less,
        (Some(_), None) => core::cmp::Ordering::Greater,
        (Some(x), Some(y)) => y.cmp(&x),
    });
}

#[wasm_bindgen]
pub struct WalletCore {
    keys: Keys,
    /// The Delving (0xc2/0xc4) wallet. `None` for HashCover.
    wallet: Option<Wallet>,
    /// The HashCover (0xc0 tapscript) wallet. `None` for Delving.
    hashcover: Option<HcWallet>,
}

#[wasm_bindgen]
impl WalletCore {
    /// Opens a wallet from its secrets (the object returned by `newSecrets`).
    #[wasm_bindgen(constructor)]
    pub fn new(secrets: JsValue) -> Result<WalletCore> {
        let secrets: Secrets = serde_wasm_bindgen::from_value(secrets).map_err(err)?;
        let keys = Keys::from_secrets(&secrets)?;
        let wallet = if keys.kind.is_hashcover() {
            None
        } else {
            Some(
                Wallet::create_single(keys.descriptor())
                    .network(NETWORK)
                    .create_wallet_no_persist()
                    .map_err(err)?,
            )
        };
        let hashcover = keys.kind.is_hashcover().then(HcWallet::default);
        Ok(WalletCore { keys, wallet, hashcover })
    }

    #[wasm_bindgen(js_name = keyInfo)]
    pub fn key_info(&self) -> Result<JsValue> {
        to_js(&KeyInfo {
            hashcover: self.keys.kind.is_hashcover(),
            descriptor: self.keys.descriptor(),
            address: self.address(),
            shrincs_pubkey: hex(&self.keys.shrincs_pk.to_bytes()),
            p521_pubkey: (!self.keys.kind.is_hashcover())
                .then(|| hex(&self.keys.p521_sk.public_key().to_bytes())),
            secp256k1_pubkey: self.keys.secp256k1_pk().map(|x| hex(&x.serialize())),
            stateful_capacity: self.keys.structure.leaf_count(),
        })
    }

    pub fn address(&self) -> String {
        match &self.wallet {
            Some(wallet) => wallet.peek_address(KeychainKind::External, 0).address.to_string(),
            None => self.keys.hashcover_address().to_string(),
        }
    }

    /// The scripthash the explorer indexes this wallet's address under.
    #[wasm_bindgen(js_name = scriptPubkeyHex)]
    pub fn script_pubkey_hex(&self) -> String {
        match &self.wallet {
            Some(wallet) => hex(wallet.peek_address(KeychainKind::External, 0).script_pubkey().as_bytes()),
            None => hex(self.keys.hashcover_script_pubkey().as_bytes()),
        }
    }

    /// Replaces the wallet's view of the chain with `data` (see the page's sync code).
    pub fn apply(&mut self, data: JsValue) -> Result<()> {
        let data: ChainData = serde_wasm_bindgen::from_value(data).map_err(err)?;
        if let Some(hc) = &mut self.hashcover {
            return hc.apply(&self.keys, data);
        }
        // Start from a fresh wallet each time: the page always sends the full history of the
        // single address, so there is nothing to merge and no reorg to reconcile.
        let mut wallet = Wallet::create_single(self.keys.descriptor())
            .network(NETWORK)
            .create_wallet_no_persist()
            .map_err(err)?;

        let (chain, tx_update) = chain_update(data, wallet.latest_checkpoint().hash(), false)?;
        wallet
            .apply_update(Update { tx_update, chain: Some(chain), ..Default::default() })
            .map_err(err)?;
        self.wallet = Some(wallet);
        Ok(())
    }
}

fn chain_update(
    data: ChainData,
    genesis: BlockHash,
    require_local_parents: bool,
) -> Result<(CheckPoint, TxUpdate<ConfirmationBlockTime>)> {
    let mut blocks: BTreeMap<u32, BlockHash> = BTreeMap::new();
    blocks.insert(0, genesis);
    let tip_hash = BlockHash::from_str(&data.tip.hash).map_err(err)?;
    blocks.insert(data.tip.height, tip_hash);

    let mut tx_update = TxUpdate::<ConfirmationBlockTime>::default();
    let mut local_txids = HashSet::new();
    for t in &data.txs {
        let tx: Transaction = deserialize_hex(&t.hex).map_err(err)?;
        let txid = tx.compute_txid();
        if require_local_parents && t.local_pending {
            local_txids.insert(txid);
        }
        for p in &t.prevouts {
            let outpoint = bdk_wallet::bitcoin::OutPoint {
                txid: Txid::from_str(&p.txid).map_err(err)?,
                vout: p.vout,
            };
            let script = bdk_wallet::bitcoin::ScriptBuf::from_bytes(unhex(&p.script_hex)?);
            tx_update.txouts.insert(
                outpoint,
                bdk_wallet::bitcoin::TxOut {
                    value: Amount::from_sat(p.value),
                    script_pubkey: script,
                },
            );
        }
        match (&t.block, t.block_time) {
            (Some(b), Some(time)) if b.height <= data.tip.height => {
                let hash = BlockHash::from_str(&b.hash).map_err(err)?;
                blocks.insert(b.height, hash);
                let anchor = ConfirmationBlockTime {
                    block_id: BlockId {
                        height: b.height,
                        hash,
                    },
                    confirmation_time: time,
                };
                tx_update.anchors.insert((anchor, txid));
            }
            _ => {
                tx_update
                    .seen_ats
                    .insert((txid, t.seen.unwrap_or(0).max(1)));
            }
        }
        tx_update.txs.push(Arc::new(tx));
    }

    // HashCover builds spends entirely from wallet outputs, so every locally broadcast input
    // must have a parent in the snapshot or in the local queue. An evicted parent can
    // disappear from the explorer after we stop caching it; discard its cached descendants.
    if !local_txids.is_empty() {
        let mut present: HashSet<_> = tx_update.txs.iter().map(|tx| tx.compute_txid()).collect();
        loop {
            let before = tx_update.txs.len();
            tx_update.txs.retain(|tx| {
                let txid = tx.compute_txid();
                if !local_txids.contains(&txid)
                    || tx
                        .input
                        .iter()
                        .all(|input| present.contains(&input.previous_output.txid))
                {
                    return true;
                }
                present.remove(&txid);
                false
            });
            if tx_update.txs.len() == before {
                break;
            }
        }
        tx_update
            .seen_ats
            .retain(|(txid, _)| present.contains(txid));
    }

    let chain = CheckPoint::from_block_ids(
        blocks
            .into_iter()
            .map(|(height, hash)| BlockId { height, hash }),
    )
    .map_err(|_| err("bad block list"))?;
    Ok((chain, tx_update))
}

#[wasm_bindgen]
impl WalletCore {
    pub fn tip(&self) -> u32 {
        match &self.hashcover {
            Some(hc) => hc.tip,
            None => self.wallet.as_ref().map(|w| w.latest_checkpoint().height()).unwrap_or(0),
        }
    }

    pub fn balance(&self) -> Result<JsValue> {
        if let Some(hc) = &self.hashcover {
            return to_js(&hc.balance());
        }
        let wallet = self.wallet.as_ref().expect("a Delving wallet");
        let b = wallet.balance();
        let confirmed = b.confirmed.to_sat();
        let pending = (b.trusted_pending + b.untrusted_pending).to_sat();
        to_js(&BalanceOut { confirmed, pending, total: confirmed + pending })
    }

    pub fn transactions(&self) -> Result<JsValue> {
        if let Some(hc) = &self.hashcover {
            return to_js(&hc.txs);
        }
        let wallet = self.wallet.as_ref().expect("a Delving wallet");
        let mut out: Vec<TxOut> = wallet
            .transactions()
            .map(|ct| {
                let tx = &ct.tx_node.tx;
                let (sent, received) = wallet.sent_and_received(tx);
                let (height, time) = match ct.chain_position {
                    bdk_wallet::chain::ChainPosition::Confirmed { anchor, .. } => {
                        (Some(anchor.block_id.height), Some(anchor.confirmation_time))
                    }
                    bdk_wallet::chain::ChainPosition::Unconfirmed { last_seen, .. } => {
                        (None, last_seen)
                    }
                };
                TxOut {
                    txid: ct.tx_node.txid.to_string(),
                    received: received.to_sat(),
                    sent: sent.to_sat(),
                    fee: wallet.calculate_fee(tx).ok().map(|f| f.to_sat()),
                    vsize: tx.vsize() as u64,
                    height,
                    time,
                }
            })
            .collect();
        sort_transactions(&mut out);
        to_js(&out)
    }

    pub fn utxos(&self) -> Result<JsValue> {
        if let Some(hc) = &self.hashcover {
            return to_js(&hc.utxos());
        }
        let wallet = self.wallet.as_ref().expect("a Delving wallet");
        let out: Vec<UtxoOut> = wallet
            .list_unspent()
            .map(|u| UtxoOut {
                outpoint: u.outpoint.to_string(),
                value: u.txout.value.to_sat(),
                height: match u.chain_position {
                    bdk_wallet::chain::ChainPosition::Confirmed { anchor, .. } => {
                        Some(anchor.block_id.height)
                    }
                    _ => None,
                },
            })
            .collect();
        to_js(&out)
    }

    #[wasm_bindgen(js_name = isValidAddress)]
    pub fn is_valid_address(address: &str) -> bool {
        Address::from_str(address.trim())
            .ok()
            .and_then(|a| a.require_network(NETWORK).ok())
            .is_some()
    }

    /// Builds an unsigned spend. `leaf` is `"pqc"` or `"ecc"`. `sats` of 0 with `drain` sends
    /// everything. For `"pqc"`, `next_counter` is the page's next unused SHRINCS counter (or
    /// `undefined` if the key may only sign statelessly), so that the fee is budgeted for the
    /// signature sizes the key will actually produce. HashCover wallets only have the `"pqc"`
    /// (SHRINCS) leaf.
    pub fn build(
        &mut self,
        to: &str,
        sats: u64,
        drain: bool,
        fee_rate_sat_vb: f64,
        leaf: &str,
        next_counter: Option<u64>,
    ) -> Result<JsValue> {
        if self.hashcover.is_some() {
            return self.hashcover_build(to, sats, drain, fee_rate_sat_vb, leaf, next_counter);
        }
        let address = Address::from_str(to.trim())
            .map_err(err)?
            .require_network(NETWORK)
            .map_err(|_| err("not a signet address"))?;
        let fee_rate = FeeRate::from_sat_per_kwu((fee_rate_sat_vb.max(1.0) * 250.0).round() as u64);
        let wallet = self.wallet.as_mut().expect("a Delving wallet");
        let inputs = wallet.list_unspent().count().max(1);
        let size_signer = ShrincsSigner::new(
            self.keys.shrincs_sk.clone(),
            ReservedCounters {
                key: self.keys.shrincs_pk,
                counters: next_counter
                    .map(|c| (c..c.saturating_add(inputs as u64)).collect())
                    .unwrap_or_default(),
                used: vec![],
            },
        );

        let mut builder = wallet.build_tx();
        if drain {
            builder.drain_wallet().drain_to(address.script_pubkey());
        } else {
            builder.add_recipient(address.script_pubkey(), Amount::from_sat(sats));
        }
        builder.fee_rate(fee_rate);
        match leaf {
            "ecc" => {
                builder.p2mr_ecc_spend();
            }
            "pqc" => {
                // The SHRINCS part with its sighash type byte. The P-521 and secp256k1 parts of
                // a hybrid signature are added by the descriptor's weight estimate itself.
                let size = size_signer.max_next_signature_size(inputs).map_err(err)?;
                builder.shrincs_signature_size(size);
            }
            other => return Err(err(format!("unknown leaf {other}"))),
        }
        let psbt = builder.finish().map_err(err)?;
        let fee = psbt.fee().map_err(err)?.to_sat();
        let amount: u64 = psbt
            .unsigned_tx
            .output
            .iter()
            .filter(|o| o.script_pubkey == address.script_pubkey())
            .map(|o| o.value.to_sat())
            .sum();
        let est_vsize = (fee as f64 / fee_rate_sat_vb.max(1.0)).round() as u64;
        to_js(&Built {
            inputs: psbt.inputs.len(),
            psbt: psbt.to_string(),
            amount,
            fee,
            fee_rate: fee_rate_sat_vb,
            est_vsize,
        })
    }

    /// Signs and finalizes a PSBT from `build`, then checks every input against the node's rules.
    ///
    /// For `"pqc"`, `reserved` holds the SHRINCS counters the page has already recorded as used
    /// (one per input). With none, or once they run out, SHRINCS signs statelessly.
    /// `aux` is 32 bytes of fresh randomness per P-521 signature.
    pub fn sign(&self, psbt: &str, leaf: &str, reserved: Vec<u64>, aux: &[u8]) -> Result<JsValue> {
        if self.hashcover.is_some() {
            return self.hashcover_sign(psbt, leaf, reserved);
        }
        let mut psbt = Psbt::from_str(psbt).map_err(err)?;
        let aux: [u8; 32] = aux.try_into().map_err(|_| err("aux must be 32 bytes"))?;
        let mut used = vec![];
        let secp256k1 = self.keys.secp256k1.as_ref();
        let signed = match leaf {
            "ecc" => {
                p2mr::sign_p521(&mut psbt, &self.keys.p521_sk, secp256k1, &aux).map_err(err)?
            }
            "pqc" => {
                let store = ReservedCounters {
                    key: self.keys.shrincs_pk,
                    counters: reserved.into_iter().collect(),
                    used: vec![],
                };
                let mut signer = ShrincsSigner::new(self.keys.shrincs_sk.clone(), store);
                // Only a hybrid PQC key needs the ECC keys; a `shrincs()` key is signed alone.
                let hybrid = self.keys.kind.pqc_is_hybrid();
                let p521 = hybrid.then_some(&self.keys.p521_sk);
                let secp256k1 = secp256k1.filter(|_| hybrid);
                let sigs = p2mr::sign_pqc(&mut psbt, &mut signer, p521, secp256k1).map_err(err)?;
                if let Some(store) = signer.store() {
                    used = store.used.clone();
                }
                sigs
            }
            other => return Err(err(format!("unknown leaf {other}"))),
        };
        if signed.is_empty() {
            return Err(err("no input could be signed with this wallet's keys"));
        }
        let wallet = self.wallet.as_ref().expect("a Delving wallet");
        if !wallet.finalize_psbt(&mut psbt).map_err(err)? {
            return Err(err("the transaction could not be finalized"));
        }
        let expected = if leaf == "ecc" { MrLeafVersion::Ecc } else { MrLeafVersion::Pqc };
        for i in 0..psbt.inputs.len() {
            let spend = p2mr::verify_finalized_psbt_input(&psbt, i).map_err(err)?;
            if spend.leaf.leaf_version() != expected {
                return Err(err("input spent through the wrong leaf"));
            }
        }
        let fee = psbt.fee().map_err(err)?.to_sat();
        let tx = psbt.extract_tx().map_err(err)?;
        let vsize = tx.vsize() as u64;
        to_js(&Signed {
            tx_hex: serialize_hex(&tx),
            txid: tx.compute_txid().to_string(),
            vsize,
            weight: tx.weight().to_wu(),
            fee,
            fee_rate: fee as f64 / vsize as f64,
            signatures: signed
                .iter()
                .map(|s| SignedSig {
                    input: s.input_index,
                    key: s.key.to_string().chars().take(24).collect(),
                    key_size: s.key.to_bytes().len(),
                    size: s.size,
                    shrincs: s.shrincs.map(|k| format!("{k:?}")),
                })
                .collect(),
            counters_used: used,
        })
    }

    // ---- HashCover (0xc0 tapscript) ---------------------------------------------------------

    fn hashcover_build(
        &self,
        to: &str,
        sats: u64,
        drain: bool,
        fee_rate_sat_vb: f64,
        leaf: &str,
        next_counter: Option<u64>,
    ) -> Result<JsValue> {
        if leaf != "pqc" {
            return Err(err("a HashCover wallet has only one leaf (SHRINCS)"));
        }
        let address = Address::from_str(to.trim())
            .map_err(err)?
            .require_network(NETWORK)
            .map_err(|_| err("not a signet address"))?;
        let hc = self.hashcover.as_ref().expect("a HashCover wallet");
        if hc.utxos.is_empty() {
            return Err(err("no spendable coins"));
        }

        let mut candidates: Vec<(OutPoint, HcUtxo)> =
            hc.utxos.iter().map(|(o, u)| (*o, u.clone())).collect();
        candidates.sort_by(|a, b| b.1.value.cmp(&a.1.value));

        let script = self.keys.hashcover_script();
        let control = self.keys.hashcover_control_block();
        let fee_rate = fee_rate_sat_vb.max(1.0);
        let recipient = address.script_pubkey();
        let change_script = self.keys.hashcover_script_pubkey();
        let mut tx = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: Vec::new(),
            output: vec![BitcoinTxOut { value: Amount::from_sat(sats), script_pubkey: recipient }],
        };
        let fee_for = |tx: &Transaction| (fee_rate * tx.vsize() as f64).ceil() as u64;
        let mut total = 0u64;
        let mut fee_without_change = fee_for(&tx);
        for (outpoint, utxo) in candidates {
            let counter = next_counter.and_then(|n| n.checked_add(tx.input.len() as u64));
            let sig_size = self.keys.structure.signature_size(counter) + 1;
            let mut witness = Witness::new();
            witness.push(vec![0u8; sig_size]);
            witness.push(script.as_bytes());
            witness.push(&control);
            tx.input.push(TxIn {
                previous_output: outpoint,
                sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                witness,
                ..Default::default()
            });
            let fee_with_input = fee_for(&tx);
            if !drain && utxo.value <= fee_with_input - fee_without_change {
                tx.input.pop();
                // Candidates are descending by value. The next input has the same witness cost.
                break;
            }
            if tx.weight().to_wu() > MAX_STANDARD_TX_WEIGHT {
                return Err(err("transaction exceeds the standard weight limit; try a smaller payment"));
            }
            total += utxo.value;
            fee_without_change = fee_with_input;
            if !drain && total >= sats.saturating_add(fee_without_change) {
                break;
            }
        }
        let remainder = total.checked_sub(fee_without_change)
            .filter(|_| !tx.input.is_empty())
            .ok_or_else(|| err("not enough coins to pay the fee"))?;
        let amount = if drain { remainder } else { sats };
        let mut fee = fee_without_change;
        if !drain {
            fee = total.checked_sub(sats).filter(|fee| *fee >= fee_without_change)
                .ok_or_else(|| err("not enough coins (after fees)"))?;
            let dust = change_script.minimal_non_dust().to_sat();
            tx.output.push(BitcoinTxOut { value: Amount::ZERO, script_pubkey: change_script.clone() });
            let fee_with_change = fee_for(&tx);
            let change = fee.checked_sub(fee_with_change).filter(|change| *change >= dust);
            match change {
                Some(change) => {
                    if tx.weight().to_wu() > MAX_STANDARD_TX_WEIGHT {
                        return Err(err("change would exceed the standard transaction weight limit; try a smaller payment"));
                    }
                    tx.output[1].value = Amount::from_sat(change);
                    fee = fee_with_change;
                }
                _ => { tx.output.pop(); }
            }
        }
        tx.output[0].value = Amount::from_sat(amount);
        if tx.output[0].value < tx.output[0].script_pubkey.minimal_non_dust() {
            return Err(err("the recipient output would be dust"));
        }
        let est_vsize = tx.vsize() as u64;
        for input in &mut tx.input {
            input.witness = Witness::new();
        }
        let mut psbt = Psbt::from_unsigned_tx(tx).map_err(err)?;
        for (input, txin) in psbt.inputs.iter_mut().zip(&psbt.unsigned_tx.input) {
            input.witness_utxo = Some(BitcoinTxOut {
                value: Amount::from_sat(hc.utxos[&txin.previous_output].value),
                script_pubkey: change_script.clone(),
            });
        }
        to_js(&Built {
            psbt: psbt.to_string(),
            inputs: psbt.inputs.len(),
            amount,
            fee,
            fee_rate: fee as f64 / est_vsize as f64,
            est_vsize,
        })
    }

    fn hashcover_sign(
        &self,
        built: &str,
        leaf: &str,
        reserved: Vec<u64>,
    ) -> Result<JsValue> {
        if leaf != "pqc" {
            return Err(err("a HashCover wallet has only one leaf (SHRINCS)"));
        }
        let psbt = Psbt::from_str(built).map_err(err)?;
        let fee = psbt.fee().map_err(err)?.to_sat();
        let mut tx = psbt.unsigned_tx;
        let wallet = self.hashcover.as_ref().expect("a HashCover wallet");
        let script_pubkey = self.keys.hashcover_script_pubkey();
        let prevouts = tx.input.iter().zip(psbt.inputs).map(|(txin, input)| {
            let utxo = wallet.utxos.get(&txin.previous_output)
                .ok_or_else(|| err("an input is no longer spendable; review the transaction again"))?;
            input.witness_utxo.filter(|out| out.value.to_sat() == utxo.value && out.script_pubkey == script_pubkey)
                .ok_or_else(|| err("the transaction's previous output does not match the wallet"))
        }).collect::<Result<Vec<_>>>()?;
        if tx.input.is_empty() || reserved.windows(2).any(|pair| pair[0] >= pair[1]) {
            return Err(err("invalid transaction inputs or reserved counters"));
        }
        let script = self.keys.hashcover_script();
        let leaf_hash = self.keys.hashcover_leaf_hash();
        let control = self.keys.hashcover_control_block();
        let mut used = Vec::new();
        let mut signatures = Vec::with_capacity(tx.input.len());

        for i in 0..tx.input.len() {
            let counter = reserved
                .get(i)
                .copied()
                .filter(|c| self.keys.structure.leaf_position(*c).is_some());
            let message = shrincs::mux_sighash(
                &tx,
                i,
                &Prevouts::All(&prevouts),
                leaf_hash,
                0x03,
                TapSighashType::All,
            )
            .map_err(err)?;
            let mut sig = shrincs::scheme::sign(
                message.as_byte_array(),
                b"bitcoin/tapscript",
                &self.keys.shrincs_sk,
                counter,
                None,
            )
            .map_err(err)?;
            if !shrincs::scheme::verify(
                message.as_byte_array(),
                &sig,
                b"bitcoin/tapscript",
                &self.keys.shrincs_pk,
            ) {
                return Err(err("a freshly made SHRINCS signature did not verify"));
            }
            let kind = shrincs::scheme::signature_kind(&sig);
            sig.push(TapSighashType::All as u8);
            if let Some(counter) = counter {
                used.push(counter);
            }
            let mut witness = Witness::new();
            witness.push(&sig);
            witness.push(script.as_bytes());
            witness.push(&control);
            tx.input[i].witness = witness;
            signatures.push(SignedSig {
                input: i,
                key: hex(self.keys.shrincs_pk.as_bytes()).chars().take(24).collect(),
                key_size: self.keys.shrincs_pk.as_bytes().len(),
                size: sig.len(),
                shrincs: kind.map(|k| format!("{k:?}")),
            });
        }

        let vsize = tx.vsize() as u64;
        to_js(&Signed {
            tx_hex: serialize_hex(&tx),
            txid: tx.compute_txid().to_string(),
            vsize,
            weight: tx.weight().to_wu(),
            fee,
            fee_rate: fee as f64 / vsize as f64,
            signatures,
            counters_used: used,
        })
    }
}

/// The stateful capacity and the signature size at each counter, for the page's state display.
#[wasm_bindgen(js_name = shrincsSignatureSize)]
pub fn shrincs_signature_size(structure_hex: &str, counter: Option<u64>) -> Result<usize> {
    let b: [u8; 2] = unhex(structure_hex)?.try_into().map_err(|_| err("structure must be 2 bytes"))?;
    let s = Structure::from_bytes(b).map_err(err)?;
    Ok(s.signature_size(counter.filter(|c| s.leaf_position(*c).is_some())))
}
