//! A single-address Waystone wallet: one output script with a post-quantum leaf and an ECC leaf.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::str::FromStr;

use bdk_wayscript::secp521r1;
use bdk_wayscript::shrincs::{self, SignatureKind, Structure};
use bdk_wayscript::{Leaf, PublicKey, ScriptTree, SighashCache, Signer};
use bitcoin::consensus::encode::{deserialize_hex, serialize_hex};
use bitcoin::hex::{DisplayHex, FromHex};
use bitcoin::key::{Keypair, Secp256k1};
use bitcoin::{
    Address, Amount, Network, OutPoint, Psbt, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Txid,
    Witness, WitnessProgram, WitnessVersion, absolute, transaction,
};
use serde::{Deserialize, Serialize};

const NETWORK: Network = Network::Signet;
/// Marks the secrets as those of a wallet with this output design. Secrets of the earlier wallet,
/// for the P2MR leaves of SHRINCSnet's first chain, have no design and are refused.
const DESIGN: &str = "waystone";
const SIGHASH_ALL: u8 = 0x01;
/// The smallest output nodes relay to any witness program.
const DUST: u64 = 330;
/// The heaviest transaction nodes relay.
const MAX_STANDARD_WEIGHT: u64 = 400_000;
const COINBASE_MATURITY: u32 = 100;

pub type Error = String;
type Result<T> = core::result::Result<T, Error>;

fn text(e: impl core::fmt::Display) -> Error {
    e.to_string()
}

fn unhex<const N: usize>(what: &str, s: &str) -> Result<[u8; N]> {
    <[u8; N]>::from_hex(s).map_err(|_| format!("{what} must be {N} bytes of hex"))
}

fn parse_structure(s: &str) -> Result<Structure> {
    let structure = Structure::from_bytes(unhex("structure", s)?).map_err(text)?;
    if structure.depth() == 0 {
        return Err("the SHRINCS tree must have a depth of at least 1".into());
    }
    Ok(structure)
}

pub fn parse_address(address: &str) -> Result<Address> {
    Address::from_str(address.trim())
        .map_err(text)?
        .require_network(NETWORK)
        .map_err(|_| "not a signet address".into())
}

pub fn shrincs_signature_size(structure_hex: &str, counter: Option<u64>) -> Result<usize> {
    Ok(parse_structure(structure_hex)?.signature_size(counter))
}

/// The secrets of a wallet. `kind` gives the keys of the two leaves, where S is SHRINCS, P is P-521
/// and X is secp256k1:
///
/// | kind | PQC leaf | ECC leaf |
/// |---|---|---|
/// | `pqc` | S (key type 0x40) | P (0x02) |
/// | `hybrid` | P and S (0x42) | P (0x02) |
/// | `pqc_secp256k1` | S (0x40) | X and P (0x03) |
/// | `hybrid_secp256k1` | X, P and S (0x43) | X and P (0x03) |
#[derive(Serialize, Deserialize, Clone)]
pub struct Secrets {
    #[serde(default)]
    pub design: String,
    pub kind: String,
    /// 48-byte SHRINCS key generation seed, hex.
    pub shrincs_seed: String,
    /// The SHRINCS tree structure, 2 bytes, hex.
    pub structure: String,
    /// 66-byte P-521 secret key, hex.
    pub p521_secret: String,
    /// 32-byte secp256k1 secret key, hex, for the `*_secp256k1` kinds only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secp256k1_secret: Option<String>,
}

impl Secrets {
    pub fn new(
        kind: &str,
        depth: u8,
        shrincs_seed: &[u8],
        p521_seed: &[u8],
        secp256k1_seed: Option<&[u8]>,
    ) -> Result<Self> {
        let mut p521: [u8; 66] =
            p521_seed.try_into().map_err(|_| "the P-521 key needs 66 random bytes")?;
        // 521 bits. The key is refused if it is not below the order of the curve, which random
        // bytes do not do with a probability to speak of.
        p521[0] &= 1;
        let secrets = Secrets {
            design: DESIGN.into(),
            kind: kind.into(),
            shrincs_seed: shrincs_seed.to_lower_hex_string(),
            structure: Structure::unbalanced(depth).to_bytes().to_lower_hex_string(),
            p521_secret: p521.to_lower_hex_string(),
            secp256k1_secret: secp256k1_seed
                .filter(|_| kind.ends_with("_secp256k1"))
                .map(|s| s.to_lower_hex_string()),
        };
        Wallet::new(&secrets)?;
        Ok(secrets)
    }
}

#[derive(Serialize, Clone)]
pub struct LeafInfo {
    /// `"pqc"` or `"ecc"`.
    pub leaf: &'static str,
    pub key_type: u8,
    pub pubkey: String,
    pub script: String,
    pub control_block: String,
}

#[derive(Serialize)]
pub struct KeyInfo {
    pub address: String,
    pub script_pubkey: String,
    pub leaves: Vec<LeafInfo>,
    pub shrincs_pubkey: String,
    pub p521_pubkey: String,
    pub secp256k1_pubkey: Option<String>,
    pub stateful_capacity: Option<u64>,
}

#[derive(Deserialize)]
pub struct ChainData {
    pub tip: BlockRef,
    pub txs: Vec<TxData>,
}

#[derive(Deserialize, Clone)]
pub struct BlockRef {
    pub height: u32,
}

#[derive(Deserialize)]
pub struct TxData {
    pub hex: String,
    /// The block of confirmation, and its time, if confirmed.
    pub block: Option<BlockRef>,
    pub block_time: Option<u64>,
    /// When the page first saw it unconfirmed (unix seconds).
    pub seen: Option<u64>,
    /// The outputs it spends, to show fees.
    #[serde(default)]
    pub prevouts: Vec<PrevoutData>,
}

#[derive(Deserialize)]
pub struct PrevoutData {
    pub txid: String,
    pub vout: u32,
    pub value: u64,
}

#[derive(Serialize, Debug, PartialEq)]
pub struct Balance {
    pub confirmed: u64,
    pub pending: u64,
    pub total: u64,
}

#[derive(Serialize, Clone)]
pub struct TxSummary {
    pub txid: String,
    pub received: u64,
    pub sent: u64,
    pub fee: Option<u64>,
    pub vsize: u64,
    pub height: Option<u32>,
    pub time: Option<u64>,
}

#[derive(Serialize, Clone)]
pub struct Utxo {
    #[serde(serialize_with = "display")]
    pub outpoint: OutPoint,
    pub value: u64,
    pub height: Option<u32>,
    /// A coinbase output that cannot be spent yet.
    pub immature: bool,
}

fn display<S: serde::Serializer>(value: &OutPoint, s: S) -> core::result::Result<S::Ok, S::Error> {
    s.collect_str(value)
}

#[derive(Serialize)]
pub struct Built {
    pub psbt: String,
    pub inputs: usize,
    pub amount: u64,
    pub fee: u64,
    pub fee_rate: f64,
    pub est_vsize: u64,
}

#[derive(Serialize)]
pub struct SignedInput {
    pub input: usize,
    pub key_type: u8,
    /// The size of the signature, hash type byte included.
    pub size: usize,
    /// `"stateful"`, `"stateless"`, or none for the ECC leaf.
    pub shrincs: Option<&'static str>,
}

#[derive(Serialize)]
pub struct Signed {
    pub tx_hex: String,
    pub txid: String,
    pub vsize: u64,
    pub weight: u64,
    pub fee: u64,
    pub fee_rate: f64,
    pub signatures: Vec<SignedInput>,
    /// The SHRINCS counters that signed. The rest of the reserved ones stay burned.
    pub counters_used: Vec<u64>,
}

pub struct Wallet {
    structure: Structure,
    /// All keys, for the public facts.
    all: Signer,
    pqc: (Signer, PublicKey, Leaf),
    ecc: (Signer, PublicKey, Leaf),
    script_pubkey: ScriptBuf,
    address: String,
    tip: u32,
    txs: Vec<TxSummary>,
    utxos: Vec<Utxo>,
}

impl Wallet {
    pub fn new(secrets: &Secrets) -> Result<Self> {
        if secrets.design != DESIGN {
            return Err(
                "this wallet was made for SHRINCSnet's first chain, which no longer exists. Create a new wallet".into(),
            );
        }
        let (hybrid, has_secp256k1) = match secrets.kind.as_str() {
            "pqc" => (false, false),
            "hybrid" => (true, false),
            "pqc_secp256k1" => (false, true),
            "hybrid_secp256k1" => (true, true),
            other => return Err(format!("unknown wallet kind {other}")),
        };
        if has_secp256k1 != secrets.secp256k1_secret.is_some() {
            return Err(format!(
                "a {} wallet has {} secp256k1 key",
                secrets.kind,
                if has_secp256k1 { "a" } else { "no" }
            ));
        }
        let structure = parse_structure(&secrets.structure)?;
        let seed = unhex::<{ shrincs::SEED_SIZE }>("the SHRINCS seed", &secrets.shrincs_seed)?;
        let all = Signer {
            secp256k1: secrets
                .secp256k1_secret
                .as_ref()
                .map(|s| {
                    let secret = unhex::<32>("the secp256k1 secret key", s)?;
                    Keypair::from_seckey_slice(&Secp256k1::signing_only(), &secret).map_err(text)
                })
                .transpose()?,
            secp521r1: Some(
                secp521r1::SecretKey::from_slice(&unhex::<66>(
                    "the P-521 secret key",
                    &secrets.p521_secret,
                )?)
                .map_err(text)?,
            ),
            shrincs: Some(shrincs::keygen(&seed, structure).map_err(text)?.0),
        };
        let ecc = Signer { shrincs: None, ..all.clone() };
        let pqc =
            if hybrid { all.clone() } else { Signer { shrincs: all.shrincs.clone(), ..Default::default() } };
        let (pqc_key, ecc_key) =
            (pqc.public_key().map_err(text)?, ecc.public_key().map_err(text)?);
        let (root, leaves) = ScriptTree::Branch(
            Box::new(ScriptTree::Leaf(pqc_key.checksig_script())),
            Box::new(ScriptTree::Leaf(ecc_key.checksig_script())),
        )
        .build();
        let [pqc_leaf, ecc_leaf] = <[Leaf; 2]>::try_from(leaves).expect("the tree has two leaves");
        let program = WitnessProgram::new(WitnessVersion::V3, &root).map_err(text)?;
        let address = Address::from_witness_program(program, NETWORK);
        Ok(Wallet {
            structure,
            all,
            pqc: (pqc, pqc_key, pqc_leaf),
            ecc: (ecc, ecc_key, ecc_leaf),
            script_pubkey: bdk_wayscript::script_pubkey(&root),
            address: address.to_string(),
            tip: 0,
            txs: vec![],
            utxos: vec![],
        })
    }

    pub fn address(&self) -> String {
        self.address.clone()
    }

    pub fn script_pubkey(&self) -> &ScriptBuf {
        &self.script_pubkey
    }

    pub fn key_info(&self) -> KeyInfo {
        let leaf = |name, (_, key, leaf): &(Signer, PublicKey, Leaf)| LeafInfo {
            leaf: name,
            key_type: key.key_type(),
            pubkey: key.to_string(),
            script: leaf.script.to_hex_string(),
            control_block: leaf.control_block().to_lower_hex_string(),
        };
        KeyInfo {
            address: self.address(),
            script_pubkey: self.script_pubkey.to_hex_string(),
            leaves: vec![leaf("pqc", &self.pqc), leaf("ecc", &self.ecc)],
            shrincs_pubkey: self
                .all
                .shrincs
                .as_ref()
                .map(|k| k.public_key().to_string())
                .unwrap_or_default(),
            p521_pubkey: self
                .all
                .secp521r1
                .as_ref()
                .map(|k| k.public_key().to_bytes().to_lower_hex_string())
                .unwrap_or_default(),
            secp256k1_pubkey: self
                .all
                .secp256k1
                .as_ref()
                .map(|k| k.x_only_public_key().0.to_string()),
            stateful_capacity: self.structure.capacity(),
        }
    }

    /// Replaces the wallet's view of the chain. `data` has the full history of the address.
    pub fn apply(&mut self, data: &ChainData) -> Result<()> {
        struct Entry<'a> {
            tx: Transaction,
            data: &'a TxData,
            height: Option<u32>,
        }
        let mut entries: BTreeMap<Txid, Entry<'_>> = BTreeMap::new();
        for d in &data.txs {
            let tx: Transaction = deserialize_hex(&d.hex).map_err(text)?;
            let height = d.block.as_ref().map(|b| b.height).filter(|h| *h <= data.tip.height);
            let entry = Entry { data: d, height, tx };
            let txid = entry.tx.compute_txid();
            // The same transaction can come twice: from the explorer, and as one the page sent.
            if height.is_some() || !entries.contains_key(&txid) {
                entries.insert(txid, entry);
            }
        }

        // An unconfirmed transaction that conflicts with a confirmed one, or with one seen later,
        // is gone, and so is everything that spends its outputs.
        let mut order: Vec<Txid> = entries.keys().copied().collect();
        order.sort_by_key(|id| {
            let e = &entries[id];
            (e.height.is_none(), core::cmp::Reverse(e.data.seen))
        });
        let mut spent_by: HashMap<OutPoint, Txid> = HashMap::new();
        let mut gone: HashSet<Txid> = HashSet::new();
        for id in &order {
            let e = &entries[id];
            let conflict = e.tx.input.iter().any(|i| spent_by.contains_key(&i.previous_output));
            if e.height.is_none() && conflict {
                gone.insert(*id);
                continue;
            }
            spent_by.extend(e.tx.input.iter().map(|i| (i.previous_output, *id)));
        }
        loop {
            let more: Vec<Txid> = entries
                .iter()
                .filter(|(id, e)| {
                    !gone.contains(*id)
                        && e.tx.input.iter().any(|i| gone.contains(&i.previous_output.txid))
                })
                .map(|(id, _)| *id)
                .collect();
            if more.is_empty() {
                break;
            }
            gone.extend(more);
        }
        entries.retain(|id, _| !gone.contains(id));
        spent_by.retain(|_, id| !gone.contains(id));

        let mut values: HashMap<OutPoint, u64> = HashMap::new();
        let mut ours: HashMap<OutPoint, u64> = HashMap::new();
        for (txid, e) in &entries {
            for p in &e.data.prevouts {
                let txid = Txid::from_str(&p.txid).map_err(text)?;
                values.insert(OutPoint { txid, vout: p.vout }, p.value);
            }
            for (vout, o) in e.tx.output.iter().enumerate() {
                let outpoint = OutPoint { txid: *txid, vout: vout as u32 };
                values.insert(outpoint, o.value.to_sat());
                if o.script_pubkey == self.script_pubkey {
                    ours.insert(outpoint, o.value.to_sat());
                }
            }
        }

        self.tip = data.tip.height;
        self.utxos = ours
            .iter()
            .filter(|(outpoint, _)| !spent_by.contains_key(outpoint))
            .map(|(outpoint, value)| {
                let e = &entries[&outpoint.txid];
                let depth = e.height.map_or(0, |h| self.tip - h + 1);
                Utxo {
                    outpoint: *outpoint,
                    value: *value,
                    height: e.height,
                    // It has to be mature in the next block.
                    immature: e.tx.is_coinbase() && depth < COINBASE_MATURITY,
                }
            })
            .collect();
        // The largest first, which is the order in which they are spent.
        self.utxos.sort_by_key(|u| (core::cmp::Reverse(u.value), u.outpoint));
        self.txs = entries
            .iter()
            .map(|(txid, e)| {
                let sum = |map: &HashMap<OutPoint, u64>| {
                    e.tx.input.iter().filter_map(|i| map.get(&i.previous_output)).sum::<u64>()
                };
                let outputs: u64 = e.tx.output.iter().map(|o| o.value.to_sat()).sum();
                let known = e.tx.input.iter().all(|i| values.contains_key(&i.previous_output));
                TxSummary {
                    txid: txid.to_string(),
                    received: e
                        .tx
                        .output
                        .iter()
                        .filter(|o| o.script_pubkey == self.script_pubkey)
                        .map(|o| o.value.to_sat())
                        .sum(),
                    sent: sum(&ours),
                    fee: known.then(|| sum(&values).checked_sub(outputs)).flatten(),
                    vsize: e.tx.vsize() as u64,
                    height: e.height,
                    time: e.height.map_or(e.data.seen, |_| e.data.block_time),
                }
            })
            .collect();
        // Unconfirmed first, then the newest first.
        self.txs.sort_by_key(|t| {
            (t.height.is_some(), core::cmp::Reverse(t.height), core::cmp::Reverse(t.time))
        });
        Ok(())
    }

    pub fn tip(&self) -> u32 {
        self.tip
    }

    pub fn balance(&self) -> Balance {
        let sum = |confirmed: bool| {
            self.utxos.iter().filter(|u| u.height.is_some() == confirmed).map(|u| u.value).sum()
        };
        let (confirmed, pending): (u64, u64) = (sum(true), sum(false));
        Balance { confirmed, pending, total: confirmed + pending }
    }

    pub fn transactions(&self) -> &[TxSummary] {
        &self.txs
    }

    pub fn utxos(&self) -> &[Utxo] {
        &self.utxos
    }

    fn leaf(&self, leaf: &str) -> Result<&(Signer, PublicKey, Leaf)> {
        match leaf {
            "pqc" => Ok(&self.pqc),
            "ecc" => Ok(&self.ecc),
            other => Err(format!("unknown leaf {other}")),
        }
    }

    /// Builds a transaction that pays `amount`, or everything without one.
    pub fn build(
        &self,
        to: &str,
        amount: Option<u64>,
        fee_rate: f64,
        leaf: &str,
        next_counter: Option<u64>,
    ) -> Result<Built> {
        let (_, key, tree_leaf) = self.leaf(leaf)?;
        let recipient = parse_address(to)?.script_pubkey();
        if !(1.0..=10_000.0).contains(&fee_rate) {
            return Err("the fee rate must be from 1 to 10000 sat/vB".into());
        }
        if amount.is_some_and(|a| a < DUST) {
            return Err(format!("the amount must be at least {DUST} sats"));
        }
        // The witness of the input at an index, whose counter is that many after the next one.
        let witness = |index: usize| {
            let counter = next_counter.and_then(|c| c.checked_add(index as u64));
            let size =
                bdk_wayscript::signature_size(key.key_type(), self.structure.signature_size(counter));
            bdk_wayscript::key_spend_witness(&vec![0; size], tree_leaf)
        };
        let fee_of = |weight: u64| (weight.div_ceil(4) as f64 * fee_rate).ceil() as u64;
        let output = |value: u64, script: &ScriptBuf| TxOut {
            value: Amount::from_sat(value),
            script_pubkey: script.clone(),
        };

        let mut tx = Transaction {
            version: transaction::Version::TWO,
            lock_time: absolute::LockTime::from_height(self.tip).unwrap_or(absolute::LockTime::ZERO),
            input: vec![],
            output: vec![output(amount.unwrap_or(0), &recipient)],
        };
        let mut coins = self.utxos.iter().filter(|u| !u.immature).peekable();
        if coins.peek().is_none() {
            return Err("the wallet has no coins to spend".into());
        }
        let mut spent: Vec<TxOut> = vec![];
        let mut total = 0u64;
        // Adds coins until they pay the amount and the fee. The change, if it is not dust, pays
        // for its own output.
        let fee = loop {
            let coin = coins.next();
            if let Some(coin) = coin {
                tx.input.push(TxIn {
                    previous_output: coin.outpoint,
                    script_sig: ScriptBuf::new(),
                    sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                    witness: witness(tx.input.len()),
                });
                spent.push(output(coin.value, &self.script_pubkey));
                total += coin.value;
            }
            let weight = tx.weight().to_wu();
            if weight > MAX_STANDARD_WEIGHT {
                return Err(
                    "this needs too many coins for one transaction. Send a smaller amount, or use the ECC leaf".into(),
                );
            }
            let fee = fee_of(weight);
            match amount {
                None if coins.peek().is_some() => continue,
                None => {
                    let value = total.saturating_sub(fee);
                    if value < DUST {
                        return Err(format!("the balance of {total} sats does not pay the fee of {fee} sats"));
                    }
                    tx.output[0].value = Amount::from_sat(value);
                    break total - value;
                }
                Some(amount) if total >= amount.saturating_add(fee) => {
                    let mut with_change = tx.clone();
                    with_change.output.push(output(0, &self.script_pubkey));
                    let weight = with_change.weight().to_wu();
                    let fee = fee_of(weight);
                    let change = (total - amount).saturating_sub(fee);
                    if change >= DUST && weight <= MAX_STANDARD_WEIGHT {
                        with_change.output[1].value = Amount::from_sat(change);
                        tx = with_change;
                        break fee;
                    }
                    break total - amount;
                }
                Some(amount) if coin.is_none() || coins.peek().is_none() => {
                    return Err(format!(
                        "not enough coins: {total} sats for an amount of {amount} sats and a fee of {fee} sats"
                    ));
                }
                Some(_) => {}
            }
        };

        let est_vsize = tx.vsize() as u64;
        let amount = tx.output[0].value.to_sat();
        tx.input.iter_mut().for_each(|i| i.witness = Witness::new());
        let mut psbt = Psbt::from_unsigned_tx(tx).map_err(text)?;
        for (input, spent) in psbt.inputs.iter_mut().zip(spent) {
            input.witness_utxo = Some(spent);
        }
        Ok(Built {
            inputs: psbt.inputs.len(),
            psbt: psbt.serialize_hex(),
            amount,
            fee,
            fee_rate: fee as f64 / est_vsize as f64,
            est_vsize,
        })
    }

    /// Signs a transaction from [`Wallet::build`], and checks it against the node's rules.
    pub fn sign(&self, psbt: &str, leaf: &str, reserved: &[u64], aux: &[u8; 32]) -> Result<Signed> {
        let (signer, key, tree_leaf) = self.leaf(leaf)?;
        let has_shrincs = signer.shrincs.is_some();
        if !reserved.is_empty() && !has_shrincs {
            return Err("the ECC leaf uses no SHRINCS counters".into());
        }
        if reserved.iter().collect::<HashSet<_>>().len() != reserved.len() {
            return Err("a SHRINCS counter is reserved twice".into());
        }
        let psbt =
            Psbt::deserialize(&Vec::from_hex(psbt).map_err(text)?).map_err(text)?;
        let spent = psbt
            .inputs
            .iter()
            .map(|i| i.witness_utxo.clone().filter(|o| o.script_pubkey == self.script_pubkey))
            .collect::<Option<Vec<TxOut>>>()
            .ok_or("an input does not spend an output of this wallet")?;
        let mut tx = psbt.unsigned_tx;

        let mut signatures = vec![];
        let mut counters_used = vec![];
        let mut witnesses = vec![];
        let cache = SighashCache::new(&tx, &spent).map_err(text)?;
        for input in 0..tx.input.len() {
            let message = cache.message(input, SIGHASH_ALL, tree_leaf, key).map_err(text)?;
            let counter =
                reserved.get(input).copied().filter(|c| self.structure.leaf_position(*c).is_some());
            let signature = signer.sign(&message, SIGHASH_ALL, counter, aux).map_err(text)?;
            counters_used.extend(counter);
            let shrincs_part = bdk_wayscript::signature_size(key.key_type(), 0) - 1;
            signatures.push(SignedInput {
                input,
                key_type: key.key_type(),
                size: signature.len(),
                shrincs: if !has_shrincs {
                    None
                } else {
                    match shrincs::signature_kind(&signature[shrincs_part..signature.len() - 1]) {
                        Some(SignatureKind::Stateful { .. }) => Some("stateful"),
                        Some(SignatureKind::Stateless) => Some("stateless"),
                        None => return Err("SHRINCS made a malformed signature".into()),
                    }
                },
            });
            witnesses.push(bdk_wayscript::key_spend_witness(&signature, tree_leaf));
        }
        for (input, witness) in tx.input.iter_mut().zip(witnesses) {
            input.witness = witness;
        }
        let cache = SighashCache::new(&tx, &spent).map_err(text)?;
        for input in 0..tx.input.len() {
            bdk_wayscript::verify_key_spend(&cache, input).map_err(text)?;
        }

        let sum = |outputs: &[TxOut]| outputs.iter().map(|o| o.value.to_sat()).sum::<u64>();
        let fee = sum(&spent)
            .checked_sub(sum(&tx.output))
            .ok_or("the outputs are worth more than the inputs")?;
        let vsize = tx.vsize() as u64;
        Ok(Signed {
            tx_hex: serialize_hex(&tx),
            txid: tx.compute_txid().to_string(),
            vsize,
            weight: tx.weight().to_wu(),
            fee,
            fee_rate: fee as f64 / vsize as f64,
            signatures,
            counters_used,
        })
    }
}
