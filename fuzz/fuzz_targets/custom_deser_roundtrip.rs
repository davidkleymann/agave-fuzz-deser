#![no_main]

//! Bidirectional wincode roundtrip fuzzing for types that implement
//! `SchemaRead`/`SchemaWrite` manually or via a `#[wincode(with = ...)]`
//! custom helper.

use {
    arbitrary::Unstructured,
    libfuzzer_sys::fuzz_target,
    solana_bls_signatures::{
        BLS_SIGNATURE_AFFINE_SIZE, BLS_SIGNATURE_COMPRESSED_SIZE, Signature as BLSSignature,
        SignatureCompressed as BLSSignatureCompressed,
    },
    solana_gossip::{contact_info::ContactInfo, crds_data::CrdsData},
    solana_hash::Hash,
    solana_pubkey::Pubkey,
    solana_short_vec::ShortU16,
    std::net::{IpAddr, Ipv4Addr},
    wincode::SchemaWrite,
};

const MAX_SMALL_VEC: usize = 32;
const MAX_STRING_LEN: usize = 32;
const MAX_MUTATIONS: usize = 64;
const MAX_EXTENSION_BYTES: usize = 256;
const MAX_MUTATED_BYTES: usize = 8192;

/// For any input that deserializes, assert that re-serializing reproduces the
/// exact original bytes.
macro_rules! fuzz_roundtrip {
    ($data:expr, $ty:ty) => {
        if let Ok(value) = wincode::deserialize_exact::<$ty>($data) {
            let serialized = wincode::serialize(&value).expect("serialize should succeed");
            assert_eq!(
                $data,
                serialized,
                "deserialize -> serialize != original_data for type {}\nserialized {:?}\noriginal   {:?}",
                stringify!($ty),
                serialized,
                $data,
            );
        }
    };
}

/// For any input that deserializes, assert that re-serializing reproduces the
/// exact original bytes, and that the value survives a full roundtrip.
macro_rules! fuzz_roundtrip_deserialize {
    ($data:expr, $ty:ty) => {
        if let Ok(value) = wincode::deserialize_exact::<$ty>($data) {
            let serialized = wincode::serialize(&value).expect("serialize should succeed");
            assert_eq!(
                $data,
                serialized,
                "deserialize -> serialize != original_data for type {}\nserialized {:?}\noriginal   {:?}",
                stringify!($ty),
                serialized,
                $data,
            );
            let roundtrip: $ty =
                wincode::deserialize_exact(&serialized).expect("roundtrip deserialize should succeed");
            assert_eq!(value, roundtrip, "roundtrip failed for {}", stringify!($ty));
        }
    };
}

macro_rules! run_roundtrip {
    ($seed_u:expr, $mutation_u:expr, $seed:expr, $ty:ty) => {{
        let mut bytes = $seed($seed_u);
        mutate_bytes(&mut bytes, $mutation_u);
        fuzz_roundtrip!(bytes.as_slice(), $ty);
    }};
}

macro_rules! run_roundtrip_deserialize {
    ($seed_u:expr, $mutation_u:expr, $seed:expr, $ty:ty) => {{
        let mut bytes = $seed($seed_u);
        mutate_bytes(&mut bytes, $mutation_u);
        fuzz_roundtrip_deserialize!(bytes.as_slice(), $ty);
    }};
}

#[derive(SchemaWrite)]
struct DataShredHeaderSeed {
    parent_offset: u16,
    flags: u8,
    size: u16,
}

#[derive(SchemaWrite)]
struct ErasureConfigSeed {
    num_data: usize,
    num_coding: usize,
}

#[derive(SchemaWrite)]
struct ErasureMetaSeed {
    // `ErasureMeta::fec_set_index` is written as a legacy u64.
    fec_set_index: u64,
    first_coding_index: u64,
    first_received_coding_index: u64,
    config: ErasureConfigSeed,
}

#[derive(SchemaWrite)]
struct ContactInfoSeed {
    pubkey: Pubkey,
    #[wincode(with = "solana_wincode_varint::Leb128Int<u64>")]
    wallclock: u64,
    outset: u64,
    shred_version: u16,
    version: solana_version::Version,
    #[wincode(with = "wincode::containers::Vec<IpAddr, ShortU16>")]
    addrs: Vec<IpAddr>,
    #[wincode(with = "wincode::containers::Vec<SocketEntrySeed, ShortU16>")]
    sockets: Vec<SocketEntrySeed>,
    #[wincode(with = "wincode::containers::Vec<TlvRecordSeed, ShortU16>")]
    extensions: Vec<TlvRecordSeed>,
}

#[derive(SchemaWrite)]
struct SocketEntrySeed {
    key: u8,
    index: u8,
    #[wincode(with = "solana_wincode_varint::Leb128Int<u16>")]
    offset: u16,
}

#[derive(SchemaWrite)]
struct TlvRecordSeed {
    typ: u8,
    #[wincode(with = "wincode::containers::Vec<u8, ShortU16>")]
    bytes: Vec<u8>,
}

#[derive(SchemaWrite)]
struct StoredExtendedRewardSeed {
    pubkey: String,
    lamports: i64,
    post_balance: u64,
    reward_type: Option<solana_transaction_status::RewardType>,
    commission: Option<u8>,
    commission_bps: Option<u16>,
}

#[derive(SchemaWrite)]
struct GossipVoteSeed {
    from: Pubkey,
    transaction: solana_transaction::Transaction,
    wallclock: u64,
}

fn arb_bool(u: &mut Unstructured<'_>) -> bool {
    u.arbitrary::<bool>().unwrap_or(false)
}

fn arb_len(u: &mut Unstructured<'_>, max: usize) -> usize {
    u.int_in_range(0..=max).unwrap_or(0)
}

fn arb_array<const N: usize>(u: &mut Unstructured<'_>) -> [u8; N] {
    let mut out = [0; N];
    for byte in &mut out {
        *byte = u.arbitrary::<u8>().unwrap_or(0);
    }
    out
}

fn arb_vec(u: &mut Unstructured<'_>, max: usize) -> Vec<u8> {
    let len = arb_len(u, max);
    (0..len).map(|_| u.arbitrary::<u8>().unwrap_or(0)).collect()
}

fn arb_ascii_string(u: &mut Unstructured<'_>, max: usize) -> String {
    let len = arb_len(u, max);
    (0..len)
        .map(|_| {
            let byte = u.arbitrary::<u8>().unwrap_or(b'a');
            char::from(b' ' + byte % 95)
        })
        .collect()
}

fn arb_hash(u: &mut Unstructured<'_>) -> Hash {
    Hash::new_from_array(arb_array(u))
}

fn arb_pubkey(u: &mut Unstructured<'_>) -> Pubkey {
    Pubkey::new_from_array(arb_array(u))
}

fn arb_u64_vec(u: &mut Unstructured<'_>, max: usize) -> Vec<u64> {
    let len = arb_len(u, max);
    (0..len)
        .map(|_| u.arbitrary::<u64>().unwrap_or_default())
        .collect()
}

fn serialize_seed<T>(value: &T) -> Vec<u8>
where
    T: SchemaWrite<wincode::config::DefaultConfig, Src = T>,
{
    wincode::serialize(value).expect("seed serialization should succeed")
}

fn push_u16(bytes: &mut Vec<u8>, value: u16) {
    bytes.extend_from_slice(&value.to_le_bytes());
}

fn push_leb_u16(bytes: &mut Vec<u8>, mut value: u16) {
    loop {
        let mut byte = (value & 0x7f) as u8;
        value >>= 7;
        if value != 0 {
            byte |= 0x80;
        }
        bytes.push(byte);
        if value == 0 {
            break;
        }
    }
}

fn mutate_bytes(bytes: &mut Vec<u8>, u: &mut Unstructured<'_>) {
    let max_len = bytes
        .len()
        .saturating_add(MAX_EXTENSION_BYTES)
        .min(MAX_MUTATED_BYTES);
    let Ok(mutation_count) = u.int_in_range(0..=MAX_MUTATIONS) else {
        return;
    };
    for _ in 0..mutation_count {
        let Ok(op) = u.arbitrary::<u8>() else {
            break;
        };
        match op % 6 {
            0 => {
                if bytes.is_empty() {
                    continue;
                }
                let Ok(index) = u.int_in_range(0..=bytes.len() - 1) else {
                    break;
                };
                let Ok(value) = u.arbitrary::<u8>() else {
                    break;
                };
                bytes[index] = value;
            }
            1 => {
                if bytes.is_empty() {
                    continue;
                }
                let Ok(index) = u.int_in_range(0..=bytes.len() - 1) else {
                    break;
                };
                let Ok(bit) = u.int_in_range(0..=7) else {
                    break;
                };
                bytes[index] ^= 1u8 << bit;
            }
            2 => {
                if bytes.is_empty() {
                    continue;
                }
                let Ok(index) = u.int_in_range(0..=bytes.len() - 1) else {
                    break;
                };
                let Ok(value) = u.arbitrary::<u8>() else {
                    break;
                };
                let len = arb_len(u, 8).min(bytes.len() - index);
                bytes[index..index + len].fill(value);
            }
            3 => {
                if bytes.is_empty() {
                    continue;
                }
                let Ok(index) = u.int_in_range(0..=bytes.len() - 1) else {
                    break;
                };
                let Ok(other) = u.int_in_range(0..=bytes.len() - 1) else {
                    break;
                };
                bytes.swap(index, other);
            }
            4 => {
                let remaining_capacity = max_len.saturating_sub(bytes.len());
                if remaining_capacity == 0 {
                    continue;
                }
                let Ok(index) = u.int_in_range(0..=bytes.len()) else {
                    break;
                };
                let len = arb_len(u, 8).min(remaining_capacity);
                let inserted = arb_vec(u, len);
                bytes.splice(index..index, inserted);
            }
            _ => {
                if bytes.is_empty() {
                    continue;
                }
                let Ok(len) = u.int_in_range(0..=bytes.len()) else {
                    break;
                };
                bytes.truncate(len);
            }
        }
    }
}

fn seed_shred_variant(u: &mut Unstructured<'_>) -> Vec<u8> {
    let proof_size = u.arbitrary::<u8>().unwrap_or_default() & 0x0f;
    let value = if arb_bool(u) {
        solana_ledger::shred::ShredVariant::MerkleCode {
            proof_size,
            resigned: arb_bool(u),
        }
    } else {
        solana_ledger::shred::ShredVariant::MerkleData {
            proof_size,
            resigned: arb_bool(u),
        }
    };
    serialize_seed(&value)
}

fn seed_data_shred_header(u: &mut Unstructured<'_>) -> Vec<u8> {
    let reference_tick = u.arbitrary::<u8>().unwrap_or_default() & 0b0011_1111;
    let completion_flags = match u.arbitrary::<u8>().unwrap_or_default() % 3 {
        0 => 0,
        1 => 0b0100_0000,
        _ => 0b1100_0000,
    };
    serialize_seed(&DataShredHeaderSeed {
        parent_offset: u.arbitrary::<u16>().unwrap_or_default(),
        flags: reference_tick | completion_flags,
        size: u.arbitrary::<u16>().unwrap_or_default(),
    })
}

fn seed_slot_meta_v3(u: &mut Unstructured<'_>) -> Vec<u8> {
    let completed_data_indexes = (0..arb_len(u, 8))
        .map(|_| u.arbitrary::<u32>().unwrap_or_default() % 1024)
        .collect();
    let value = solana_ledger::blockstore_meta::SlotMetaV3 {
        slot: u.arbitrary::<u64>().unwrap_or_default(),
        consumed: u.arbitrary::<u64>().unwrap_or_default(),
        received: u.arbitrary::<u64>().unwrap_or_default(),
        first_shred_timestamp: u.arbitrary::<u64>().unwrap_or_default(),
        last_index: arb_bool(u).then(|| u.arbitrary::<u64>().unwrap_or_default()),
        parent_slot: arb_bool(u).then(|| u.arbitrary::<u64>().unwrap_or_default()),
        next_slots: arb_u64_vec(u, 8),
        connected_flags: solana_ledger::blockstore_meta::ConnectedFlags::from_bits_truncate(
            u.arbitrary::<u8>().unwrap_or_default(),
        ),
        completed_data_indexes,
        parent_block_id: arb_hash(u),
        replay_fec_set_index: u.arbitrary::<u32>().unwrap_or_default(),
    };
    serialize_seed(&value)
}

fn seed_erasure_meta(u: &mut Unstructured<'_>) -> Vec<u8> {
    serialize_seed(&ErasureMetaSeed {
        fec_set_index: u.arbitrary::<u32>().unwrap_or_default().into(),
        first_coding_index: u.arbitrary::<u64>().unwrap_or_default(),
        first_received_coding_index: u.arbitrary::<u64>().unwrap_or_default(),
        config: ErasureConfigSeed {
            num_data: usize::from(u.arbitrary::<u8>().unwrap_or(1)).max(1),
            num_coding: usize::from(u.arbitrary::<u8>().unwrap_or(1)).max(1),
        },
    })
}

fn seed_entry_value(u: &mut Unstructured<'_>) -> solana_entry::entry::Entry {
    solana_entry::entry::Entry {
        num_hashes: u.arbitrary::<u64>().unwrap_or_default(),
        hash: arb_hash(u),
        transactions: Vec::new(),
    }
}

fn seed_entry(u: &mut Unstructured<'_>) -> Vec<u8> {
    serialize_seed(&seed_entry_value(u))
}

fn seed_block_component(u: &mut Unstructured<'_>) -> Vec<u8> {
    let value = if arb_bool(u) {
        solana_entry::block_component::BlockComponent::new_entry_batch(vec![seed_entry_value(u)])
            .expect("non-empty entry batch should be valid")
    } else {
        solana_entry::block_component::BlockComponent::new_block_header(
            u.arbitrary::<u64>().unwrap_or_default(),
            arb_hash(u),
        )
    };
    serialize_seed(&value)
}

fn seed_block_footer_v1(u: &mut Unstructured<'_>) -> Vec<u8> {
    let value = solana_entry::block_component::BlockFooterV1 {
        bank_hash: arb_hash(u),
        block_producer_time_nanos: u.arbitrary::<u64>().unwrap_or_default(),
        block_user_agent: arb_vec(u, u8::MAX as usize),
        block_final_cert: None,
        skip_reward_cert: None,
        notar_reward_cert: None,
    };
    serialize_seed(&value)
}

fn seed_genesis_cert_block_marker(u: &mut Unstructured<'_>) -> Vec<u8> {
    let value = solana_entry::block_component::GenesisCertBlockMarker {
        slot: u.arbitrary::<u64>().unwrap_or_default(),
        block_id: arb_hash(u),
        bls_signature: BLSSignature(arb_array(u)),
        bitmap: arb_vec(
            u,
            solana_entry::block_component::GenesisCertBlockMarker::MAX_BITMAP_SIZE,
        ),
    };
    serialize_seed(&value)
}

fn seed_votes_aggregate(u: &mut Unstructured<'_>) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(BLS_SIGNATURE_COMPRESSED_SIZE + 2 + MAX_SMALL_VEC);
    bytes.extend_from_slice(&arb_array::<BLS_SIGNATURE_COMPRESSED_SIZE>(u));
    let bitmap = arb_vec(u, MAX_SMALL_VEC);
    push_u16(&mut bytes, bitmap.len() as u16);
    bytes.extend_from_slice(&bitmap);
    bytes
}

fn seed_contact_info_value(u: &mut Unstructured<'_>) -> ContactInfo {
    wincode::deserialize_exact(&seed_contact_info(u)).expect("ContactInfo seed should deserialize")
}

fn seed_contact_info(u: &mut Unstructured<'_>) -> Vec<u8> {
    let socket_count = arb_len(u, 4);
    let mut addrs = Vec::with_capacity(socket_count);
    let mut sockets = Vec::with_capacity(socket_count);
    for key in 0..socket_count {
        addrs.push(IpAddr::V4(Ipv4Addr::new(
            10,
            key as u8,
            u.arbitrary::<u8>().unwrap_or_default(),
            1 + u.arbitrary::<u8>().unwrap_or_default() % 254,
        )));
        sockets.push(SocketEntrySeed {
            key: key as u8,
            index: key as u8,
            offset: 1 + u.arbitrary::<u16>().unwrap_or_default() % 1024,
        });
    }

    let value = ContactInfoSeed {
        pubkey: arb_pubkey(u),
        wallclock: u.arbitrary::<u64>().unwrap_or_default(),
        outset: u.arbitrary::<u64>().unwrap_or_default(),
        shred_version: u.arbitrary::<u16>().unwrap_or_default(),
        version: seed_version_value(u),
        addrs,
        sockets,
        extensions: Vec::new(),
    };
    serialize_seed(&value)
}

fn seed_socket_entry(u: &mut Unstructured<'_>) -> Vec<u8> {
    serialize_seed(&SocketEntrySeed {
        key: u.arbitrary::<u8>().unwrap_or_default(),
        index: u.arbitrary::<u8>().unwrap_or_default(),
        offset: u.arbitrary::<u16>().unwrap_or_default(),
    })
}

fn seed_crds_data_value(u: &mut Unstructured<'_>) -> CrdsData {
    match u.arbitrary::<u8>().unwrap_or_default() % 3 {
        0 => CrdsData::ContactInfo(seed_contact_info_value(u)),
        1 => CrdsData::LowestSlot(
            0,
            solana_gossip::crds_data::LowestSlot::new(
                arb_pubkey(u),
                u.arbitrary::<u64>().unwrap_or_default(),
                u.arbitrary::<u64>().unwrap_or_default(),
            ),
        ),
        _ => {
            let full_slot = u.arbitrary::<u64>().unwrap_or_default();
            let incremental = (0..arb_len(u, 4))
                .map(|_| {
                    (
                        full_slot
                            .saturating_add(1)
                            .saturating_add(u.arbitrary::<u64>().unwrap_or_default()),
                        arb_hash(u),
                    )
                })
                .collect();
            CrdsData::SnapshotHashes(solana_gossip::crds_data::SnapshotHashes {
                from: arb_pubkey(u),
                full: (full_slot, arb_hash(u)),
                incremental,
                wallclock: u.arbitrary::<u64>().unwrap_or_default(),
            })
        }
    }
}

fn seed_crds_data(u: &mut Unstructured<'_>) -> Vec<u8> {
    serialize_seed(&seed_crds_data_value(u))
}

fn seed_vote(u: &mut Unstructured<'_>) -> Vec<u8> {
    serialize_seed(&GossipVoteSeed {
        from: arb_pubkey(u),
        transaction: solana_transaction::Transaction::default(),
        wallclock: u.arbitrary::<u64>().unwrap_or_default(),
    })
}

fn seed_crds_value(u: &mut Unstructured<'_>) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(64 + 256);
    bytes.extend_from_slice(&arb_array::<64>(u));
    bytes.extend_from_slice(&seed_crds_data(u));
    bytes
}

fn seed_tlv_record(u: &mut Unstructured<'_>) -> Vec<u8> {
    serialize_seed(&TlvRecordSeed {
        typ: u.arbitrary::<u8>().unwrap_or_default(),
        bytes: arb_vec(u, MAX_SMALL_VEC),
    })
}

fn seed_version(u: &mut Unstructured<'_>) -> Vec<u8> {
    let minor = u.arbitrary::<u16>().unwrap_or_default() & 0x3fff;
    let prerelease_tag = u.arbitrary::<u16>().unwrap_or_default() % 4;
    let packed_minor = minor | prerelease_tag << 14;
    let patch = if prerelease_tag == 0 {
        u.arbitrary::<u16>().unwrap_or_default()
    } else {
        0
    };

    let mut bytes = Vec::new();
    push_leb_u16(&mut bytes, u.arbitrary::<u16>().unwrap_or_default());
    push_leb_u16(&mut bytes, packed_minor);
    push_leb_u16(&mut bytes, patch);
    bytes.extend_from_slice(&u.arbitrary::<u32>().unwrap_or_default().to_le_bytes());
    bytes.extend_from_slice(&u.arbitrary::<u32>().unwrap_or_default().to_le_bytes());
    push_leb_u16(&mut bytes, u.arbitrary::<u16>().unwrap_or_default());
    bytes
}

fn seed_version_value(u: &mut Unstructured<'_>) -> solana_version::Version {
    wincode::deserialize_exact(&seed_version(u)).expect("Version seed should deserialize")
}

fn seed_stored_extended_reward(u: &mut Unstructured<'_>) -> Vec<u8> {
    serialize_seed(&StoredExtendedRewardSeed {
        pubkey: arb_ascii_string(u, MAX_STRING_LEN),
        lamports: u.arbitrary::<i64>().unwrap_or_default(),
        post_balance: u.arbitrary::<u64>().unwrap_or_default(),
        reward_type: None,
        commission: arb_bool(u).then(|| u.arbitrary::<u8>().unwrap_or_default()),
        commission_bps: arb_bool(u).then(|| u.arbitrary::<u16>().unwrap_or_default()),
    })
}

fn seed_stored_token_amount(u: &mut Unstructured<'_>) -> solana_storage_proto::StoredTokenAmount {
    solana_storage_proto::StoredTokenAmount {
        ui_amount: u.arbitrary::<f64>().unwrap_or_default(),
        decimals: u.arbitrary::<u8>().unwrap_or_default(),
        amount: arb_ascii_string(u, MAX_STRING_LEN),
    }
}

fn seed_stored_transaction_token_balance(u: &mut Unstructured<'_>) -> Vec<u8> {
    let value = solana_storage_proto::StoredTransactionTokenBalance {
        account_index: u.arbitrary::<u8>().unwrap_or_default(),
        mint: arb_ascii_string(u, MAX_STRING_LEN),
        ui_token_amount: seed_stored_token_amount(u),
        owner: arb_ascii_string(u, MAX_STRING_LEN),
        program_id: arb_ascii_string(u, MAX_STRING_LEN),
    };
    serialize_seed(&value)
}

fn seed_stored_transaction_status_meta(u: &mut Unstructured<'_>) -> Vec<u8> {
    let value = solana_storage_proto::StoredTransactionStatusMeta {
        status: Ok(()),
        fee: u.arbitrary::<u64>().unwrap_or_default(),
        pre_balances: arb_u64_vec(u, 8),
        post_balances: arb_u64_vec(u, 8),
        inner_instructions: None,
        log_messages: None,
        pre_token_balances: None,
        post_token_balances: None,
        rewards: None,
        return_data: None,
        compute_units_consumed: None,
        cost_units: None,
    };
    serialize_seed(&value)
}

fn seed_skip_reward_certificate(u: &mut Unstructured<'_>) -> Vec<u8> {
    let value = agave_votor_messages::reward_certificate::SkipRewardCertificate::try_new(
        u.arbitrary::<u64>().unwrap_or_default(),
        BLSSignatureCompressed(arb_array(u)),
        arb_vec(u, MAX_SMALL_VEC),
    )
    .expect("bounded bitmap should be valid");
    serialize_seed(&value)
}

fn seed_notar_reward_certificate(u: &mut Unstructured<'_>) -> Vec<u8> {
    let value = agave_votor_messages::reward_certificate::NotarRewardCertificate::try_new(
        u.arbitrary::<u64>().unwrap_or_default(),
        arb_hash(u),
        BLSSignatureCompressed(arb_array(u)),
        arb_vec(u, MAX_SMALL_VEC),
    )
    .expect("bounded bitmap should be valid");
    serialize_seed(&value)
}

fn seed_wire_cert_signature(u: &mut Unstructured<'_>) -> Vec<u8> {
    let value = agave_votor_messages::wire::WireCertSignature {
        signature: BLSSignature(arb_array(u)),
        bitmap: arb_vec(u, MAX_SMALL_VEC),
    };
    serialize_seed(&value)
}

fn seed_wire_vote_signature(u: &mut Unstructured<'_>) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(BLS_SIGNATURE_AFFINE_SIZE + 2);
    bytes.extend_from_slice(&arb_array::<BLS_SIGNATURE_AFFINE_SIZE>(u));
    push_u16(&mut bytes, u.arbitrary::<u16>().unwrap_or_default());
    bytes
}

fuzz_target!(|data: &[u8]| {
    let Some((&selector, payload)) = data.split_first() else {
        return;
    };
    let (seed_data, mutation_data) = payload.split_at(payload.len() / 2);
    let mut seed_u = Unstructured::new(seed_data);
    let mut mutation_u = Unstructured::new(mutation_data);

    match selector {
        // solana-ledger
        0 => run_roundtrip_deserialize!(
            &mut seed_u,
            &mut mutation_u,
            seed_shred_variant,
            solana_ledger::shred::ShredVariant
        ),
        1 => run_roundtrip_deserialize!(
            &mut seed_u,
            &mut mutation_u,
            seed_data_shred_header,
            solana_ledger::shred::DataShredHeader
        ),
        2 => run_roundtrip_deserialize!(
            &mut seed_u,
            &mut mutation_u,
            seed_slot_meta_v3,
            solana_ledger::blockstore_meta::SlotMetaV3
        ),
        3 => run_roundtrip_deserialize!(
            &mut seed_u,
            &mut mutation_u,
            seed_erasure_meta,
            solana_ledger::blockstore_meta::ErasureMeta
        ),
        // solana-entry
        4 => run_roundtrip_deserialize!(
            &mut seed_u,
            &mut mutation_u,
            seed_block_component,
            solana_entry::block_component::BlockComponent
        ),
        5 => run_roundtrip_deserialize!(
            &mut seed_u,
            &mut mutation_u,
            seed_block_footer_v1,
            solana_entry::block_component::BlockFooterV1
        ),
        6 => run_roundtrip_deserialize!(
            &mut seed_u,
            &mut mutation_u,
            seed_genesis_cert_block_marker,
            solana_entry::block_component::GenesisCertBlockMarker
        ),
        7 => run_roundtrip_deserialize!(
            &mut seed_u,
            &mut mutation_u,
            seed_votes_aggregate,
            solana_entry::block_component::VotesAggregate
        ),
        8 => run_roundtrip_deserialize!(
            &mut seed_u,
            &mut mutation_u,
            seed_entry,
            solana_entry::entry::Entry
        ),
        // solana-gossip
        9 => run_roundtrip_deserialize!(
            &mut seed_u,
            &mut mutation_u,
            seed_contact_info,
            solana_gossip::contact_info::ContactInfo
        ),
        10 => run_roundtrip_deserialize!(
            &mut seed_u,
            &mut mutation_u,
            seed_socket_entry,
            solana_gossip::contact_info::SocketEntry
        ),
        11 => run_roundtrip_deserialize!(
            &mut seed_u,
            &mut mutation_u,
            seed_crds_value,
            solana_gossip::crds_value::CrdsValue
        ),
        12 => run_roundtrip_deserialize!(
            &mut seed_u,
            &mut mutation_u,
            seed_crds_data,
            solana_gossip::crds_data::CrdsData
        ),
        13 => run_roundtrip_deserialize!(
            &mut seed_u,
            &mut mutation_u,
            seed_vote,
            solana_gossip::crds_data::Vote
        ),
        14 => run_roundtrip_deserialize!(
            &mut seed_u,
            &mut mutation_u,
            seed_tlv_record,
            solana_gossip::tlv::TlvRecord
        ),
        // solana-version
        15 => run_roundtrip_deserialize!(
            &mut seed_u,
            &mut mutation_u,
            seed_version,
            solana_version::Version
        ),
        // solana-storage-proto
        // We do not re-deserialize and compare due to lacking Eq impl.
        16 => run_roundtrip!(
            &mut seed_u,
            &mut mutation_u,
            seed_stored_extended_reward,
            solana_storage_proto::StoredExtendedReward
        ),
        17 => run_roundtrip!(
            &mut seed_u,
            &mut mutation_u,
            seed_stored_transaction_token_balance,
            solana_storage_proto::StoredTransactionTokenBalance
        ),
        18 => run_roundtrip!(
            &mut seed_u,
            &mut mutation_u,
            seed_stored_transaction_status_meta,
            solana_storage_proto::StoredTransactionStatusMeta
        ),
        // agave-votor-messages
        19 => run_roundtrip_deserialize!(
            &mut seed_u,
            &mut mutation_u,
            seed_skip_reward_certificate,
            agave_votor_messages::reward_certificate::SkipRewardCertificate
        ),
        20 => run_roundtrip_deserialize!(
            &mut seed_u,
            &mut mutation_u,
            seed_notar_reward_certificate,
            agave_votor_messages::reward_certificate::NotarRewardCertificate
        ),
        21 => run_roundtrip_deserialize!(
            &mut seed_u,
            &mut mutation_u,
            seed_wire_cert_signature,
            agave_votor_messages::wire::WireCertSignature
        ),
        22 => run_roundtrip_deserialize!(
            &mut seed_u,
            &mut mutation_u,
            seed_wire_vote_signature,
            agave_votor_messages::wire::WireVoteSignature
        ),
        _ => {}
    }
});
