// SPDX-License-Identifier: MIT OR Apache-2.0
//! Boli one-time-key vault for Solana. Test mode, unaudited, not for funds of value.
//!
//! A vault is a program-derived account that holds lamports and names one current WOTS+ public key
//! (`wots-plus-sha2-256`, RFC 8391 section 3.1). A spend carries the key, a signature by that key over the exact
//! transfer (this program, the vault, the recipient, the lamports) and the next key. After a valid signature the
//! key is recorded as spent and the next key becomes current. A spent key is refused whatever is presented with it.
//!
//! The 2,144-byte signature does not fit one transaction, so it is written in pieces to a buffer account the sender
//! creates (owned by this program, 2,144 bytes); the spend reads it and closes it.
//!
//! Instructions (first byte is the tag):
//!   0 Init   bump u8, capacity u16 LE, key [64]          accounts: payer (signer, writable), vault (writable), system program
//!   1 Write  offset u16 LE, bytes                        accounts: buffer (signer, writable)
//!   2 Spend  key [64], lamports u64 LE, next key [64]    accounts: vault (writable), buffer (signer, writable), recipient (writable), refund (writable)
//!   3 Register  key [64], next key [64], scheme u8, recovery key digest [32], record bump u8
//!                                                        accounts: payer (signer, writable), vault (writable), buffer (signer, writable), record (writable), system program
//!
//! Register writes a recovery record for the vault: a scheme code and the SHA-256 of a recovery public key, signed
//! like a spend by the vault's current one-time key, which is then spent. The record is this program's own data.
//! Nothing in this program acts on a recovery key: it is a registration, not a recovery path.

pub mod wots;

use solana_program::{
    account_info::{next_account_info, AccountInfo},
    entrypoint::ProgramResult,
    hash::hashv,
    msg,
    program::{invoke, invoke_signed},
    program_error::ProgramError,
    pubkey::Pubkey,
    rent::Rent,
    system_instruction, system_program,
    sysvar::Sysvar,
};

/// Seed of the vault address: `[VAULT_SEED, SHA-256(first key), bump]`.
pub const VAULT_SEED: &[u8] = b"boli-pq-vault";
/// First bytes of every signed spend message.
pub const DOMAIN: &[u8] = b"boli-solana-pq-vault-v1";
/// Seed of a vault's recovery record: `[RECOVERY_SEED, vault address, bump]`.
pub const RECOVERY_SEED: &[u8] = b"boli-pq-recovery";
/// First bytes of every signed registration message.
pub const RECOVERY_DOMAIN: &[u8] = b"boli-solana-pq-recovery-v1";
/// Record data: version u8, bump u8, scheme u8, zero u8, sequence u32 LE, slot u64 LE, recovery key digest [32],
/// id of the vault key that signed [32], vault [32].
pub const RECORD_LEN: usize = 112;
/// Vault data: version u8, bump u8, capacity u16 LE, spent count u16 LE, current key [64], then capacity spent key ids [32].
pub const HEADER_LEN: usize = 70;
pub const MAX_CAPACITY: u16 = 256;
pub const VERSION: u8 = 1;
/// The line logged once every check but the signature has passed. A pre-sign simulation looks for it.
pub const CHECKS_PASSED: &str = "boli-pq-vault: state checks passed";

#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VaultError {
    KeySpent = 1,
    KeyNotCurrent = 2,
    BadSignature = 3,
    NextKeyReused = 4,
    VaultExhausted = 5,
    InsufficientFunds = 6,
    BadAccount = 7,
    BadCapacity = 8,
    BadScheme = 9,
}
impl From<VaultError> for ProgramError {
    fn from(e: VaultError) -> Self {
        ProgramError::Custom(e as u32)
    }
}

/// SHA-256 of a 64-byte public key: how a key is named in the spent list and in the vault address.
pub fn key_id(public_key: &[u8]) -> [u8; 32] {
    hashv(&[public_key]).to_bytes()
}

/// The digest a spend signature covers: SHA-256(DOMAIN, program id, vault, recipient, lamports LE, next key).
pub fn spend_digest(program_id: &Pubkey, vault: &Pubkey, recipient: &Pubkey, lamports: u64, next_key: &[u8]) -> [u8; 32] {
    hashv(&[DOMAIN, program_id.as_ref(), vault.as_ref(), recipient.as_ref(), &lamports.to_le_bytes(), next_key]).to_bytes()
}

/// The digest a registration signature covers:
/// SHA-256(RECOVERY_DOMAIN, program id, vault, scheme, recovery key digest, next key).
pub fn registration_digest(program_id: &Pubkey, vault: &Pubkey, scheme: u8, recovery_key_digest: &[u8], next_key: &[u8]) -> [u8; 32] {
    hashv(&[RECOVERY_DOMAIN, program_id.as_ref(), vault.as_ref(), &[scheme], recovery_key_digest, next_key]).to_bytes()
}

/// The bytes of a recovery record.
pub fn encode_record(bump: u8, scheme: u8, sequence: u32, slot: u64, recovery_key_digest: &[u8; 32], signed_by: &[u8; 32], vault: &Pubkey) -> [u8; RECORD_LEN] {
    let mut d = [0u8; RECORD_LEN];
    d[0] = VERSION;
    d[1] = bump;
    d[2] = scheme;
    d[4..8].copy_from_slice(&sequence.to_le_bytes());
    d[8..16].copy_from_slice(&slot.to_le_bytes());
    d[16..48].copy_from_slice(recovery_key_digest);
    d[48..80].copy_from_slice(signed_by);
    d[80..112].copy_from_slice(vault.as_ref());
    d
}

#[cfg(not(feature = "no-entrypoint"))]
solana_program::entrypoint!(process_instruction);

pub fn process_instruction(program_id: &Pubkey, accounts: &[AccountInfo], data: &[u8]) -> ProgramResult {
    let (tag, rest) = data.split_first().ok_or(ProgramError::InvalidInstructionData)?;
    match tag {
        0 => init(program_id, accounts, rest),
        1 => write(program_id, accounts, rest),
        2 => spend(program_id, accounts, rest),
        3 => register(program_id, accounts, rest),
        _ => Err(ProgramError::InvalidInstructionData),
    }
}

fn init(program_id: &Pubkey, accounts: &[AccountInfo], data: &[u8]) -> ProgramResult {
    if data.len() != 3 + wots::PUBLIC_KEY_LEN {
        return Err(ProgramError::InvalidInstructionData);
    }
    let bump = data[0];
    let capacity = u16::from_le_bytes([data[1], data[2]]);
    let key = &data[3..];
    if capacity == 0 || capacity > MAX_CAPACITY {
        return Err(VaultError::BadCapacity.into());
    }
    let it = &mut accounts.iter();
    let payer = next_account_info(it)?;
    let vault = next_account_info(it)?;
    let system = next_account_info(it)?;
    if !payer.is_signer {
        return Err(ProgramError::MissingRequiredSignature);
    }
    if *system.key != system_program::ID {
        return Err(ProgramError::IncorrectProgramId);
    }
    let id = key_id(key);
    let seeds: &[&[u8]] = &[VAULT_SEED, &id, &[bump]];
    let expected = Pubkey::create_program_address(seeds, program_id).map_err(|_| ProgramError::InvalidSeeds)?;
    if expected != *vault.key {
        return Err(ProgramError::InvalidSeeds);
    }
    if vault.owner == program_id {
        return Err(ProgramError::AccountAlreadyInitialized);
    }
    if *vault.owner != system_program::ID || !vault.data_is_empty() {
        return Err(VaultError::BadAccount.into());
    }
    let space = HEADER_LEN + 32 * capacity as usize;
    let need = Rent::get()?.minimum_balance(space);
    if vault.lamports() == 0 {
        invoke_signed(
            &system_instruction::create_account(payer.key, vault.key, need, space as u64, program_id),
            &[payer.clone(), vault.clone(), system.clone()],
            &[seeds],
        )?;
    } else {
        // Somebody sent lamports to the address first: top up, then take the address over.
        let top_up = need.saturating_sub(vault.lamports());
        if top_up > 0 {
            invoke(&system_instruction::transfer(payer.key, vault.key, top_up), &[payer.clone(), vault.clone(), system.clone()])?;
        }
        invoke_signed(&system_instruction::allocate(vault.key, space as u64), &[vault.clone(), system.clone()], &[seeds])?;
        invoke_signed(&system_instruction::assign(vault.key, program_id), &[vault.clone(), system.clone()], &[seeds])?;
    }
    let mut d = vault.try_borrow_mut_data()?;
    d[0] = VERSION;
    d[1] = bump;
    d[2..4].copy_from_slice(&capacity.to_le_bytes());
    d[4..6].copy_from_slice(&0u16.to_le_bytes());
    d[6..HEADER_LEN].copy_from_slice(key);
    Ok(())
}

fn checked_buffer<'a, 'b>(program_id: &Pubkey, buffer: &'a AccountInfo<'b>) -> Result<&'a AccountInfo<'b>, ProgramError> {
    if !buffer.is_signer {
        return Err(ProgramError::MissingRequiredSignature);
    }
    if buffer.owner != program_id || buffer.data_len() != wots::SIGNATURE_LEN {
        return Err(VaultError::BadAccount.into());
    }
    Ok(buffer)
}

fn write(program_id: &Pubkey, accounts: &[AccountInfo], data: &[u8]) -> ProgramResult {
    if data.len() < 2 {
        return Err(ProgramError::InvalidInstructionData);
    }
    let offset = u16::from_le_bytes([data[0], data[1]]) as usize;
    let bytes = &data[2..];
    let buffer = checked_buffer(program_id, next_account_info(&mut accounts.iter())?)?;
    let end = offset.checked_add(bytes.len()).ok_or(ProgramError::InvalidInstructionData)?;
    if end > wots::SIGNATURE_LEN {
        return Err(ProgramError::InvalidInstructionData);
    }
    buffer.try_borrow_mut_data()?[offset..end].copy_from_slice(bytes);
    Ok(())
}

fn spend(program_id: &Pubkey, accounts: &[AccountInfo], data: &[u8]) -> ProgramResult {
    if data.len() != 2 * wots::PUBLIC_KEY_LEN + 8 {
        return Err(ProgramError::InvalidInstructionData);
    }
    let key = &data[..64];
    let lamports = u64::from_le_bytes(data[64..72].try_into().unwrap());
    let next = &data[72..];
    let it = &mut accounts.iter();
    let vault = next_account_info(it)?;
    let buffer = checked_buffer(program_id, next_account_info(it)?)?;
    let recipient = next_account_info(it)?;
    let refund = next_account_info(it)?;
    if vault.owner != program_id || vault.data_len() < HEADER_LEN {
        return Err(VaultError::BadAccount.into());
    }
    if recipient.key == vault.key || recipient.key == buffer.key || refund.key == buffer.key || refund.key == vault.key {
        return Err(VaultError::BadAccount.into());
    }
    let id = key_state_checks(vault, key, next)?;
    let keep = Rent::get()?.minimum_balance(vault.data_len());
    if lamports > vault.lamports().saturating_sub(keep) {
        return Err(VaultError::InsufficientFunds.into());
    }
    msg!(CHECKS_PASSED);

    // The signature check is last, so a simulation with an empty buffer fails here and nowhere earlier.
    let digest = spend_digest(program_id, vault.key, recipient.key, lamports, next);
    if !wots::verify_digest(key, &digest, &buffer.try_borrow_data()?) {
        return Err(VaultError::BadSignature.into());
    }

    rotate_key(vault, &id, next)?;
    let vault_after = vault.lamports() - lamports;
    **vault.try_borrow_mut_lamports()? = vault_after;
    let recipient_after = recipient.lamports().checked_add(lamports).ok_or(ProgramError::ArithmeticOverflow)?;
    **recipient.try_borrow_mut_lamports()? = recipient_after;
    close_buffer(buffer, refund)
}

/// The checks every use of a vault key passes before its signature is looked at. Returns the key's id.
fn key_state_checks(vault: &AccountInfo, key: &[u8], next: &[u8]) -> Result<[u8; 32], ProgramError> {
    let id = key_id(key);
    let next_id = key_id(next);
    let d = vault.try_borrow_data()?;
    let capacity = u16::from_le_bytes([d[2], d[3]]) as usize;
    let count = u16::from_le_bytes([d[4], d[5]]) as usize;
    if d[0] != VERSION || d.len() != HEADER_LEN + 32 * capacity || count > capacity {
        return Err(VaultError::BadAccount.into());
    }
    let spent = &d[HEADER_LEN..HEADER_LEN + 32 * count];
    if spent.chunks_exact(32).any(|s| s == id) {
        return Err(VaultError::KeySpent.into());
    }
    if d[6..HEADER_LEN] != *key {
        return Err(VaultError::KeyNotCurrent.into());
    }
    if count == capacity {
        return Err(VaultError::VaultExhausted.into());
    }
    if next == key || spent.chunks_exact(32).any(|s| s == next_id) {
        return Err(VaultError::NextKeyReused.into());
    }
    Ok(id)
}

/// Records the key as spent and makes the next key current.
fn rotate_key(vault: &AccountInfo, id: &[u8; 32], next: &[u8]) -> ProgramResult {
    let mut d = vault.try_borrow_mut_data()?;
    let count = u16::from_le_bytes([d[4], d[5]]) as usize;
    d[HEADER_LEN + 32 * count..HEADER_LEN + 32 * count + 32].copy_from_slice(id);
    d[4..6].copy_from_slice(&((count + 1) as u16).to_le_bytes());
    d[6..HEADER_LEN].copy_from_slice(next);
    Ok(())
}

/// Closes the signature buffer: its rent goes to the refund account.
fn close_buffer(buffer: &AccountInfo, refund: &AccountInfo) -> ProgramResult {
    let rent = buffer.lamports();
    **buffer.try_borrow_mut_lamports()? = 0;
    let refund_after = refund.lamports().checked_add(rent).ok_or(ProgramError::ArithmeticOverflow)?;
    **refund.try_borrow_mut_lamports()? = refund_after;
    buffer.try_borrow_mut_data()?.fill(0);
    Ok(())
}

fn register(program_id: &Pubkey, accounts: &[AccountInfo], data: &[u8]) -> ProgramResult {
    if data.len() != 2 * wots::PUBLIC_KEY_LEN + 34 {
        return Err(ProgramError::InvalidInstructionData);
    }
    let key = &data[..64];
    let next = &data[64..128];
    let scheme = data[128];
    let recovery: [u8; 32] = data[129..161].try_into().unwrap();
    let bump = data[161];
    let it = &mut accounts.iter();
    let payer = next_account_info(it)?;
    let vault = next_account_info(it)?;
    let buffer = checked_buffer(program_id, next_account_info(it)?)?;
    let record = next_account_info(it)?;
    let system = next_account_info(it)?;
    if !payer.is_signer {
        return Err(ProgramError::MissingRequiredSignature);
    }
    if *system.key != system_program::ID {
        return Err(ProgramError::IncorrectProgramId);
    }
    if vault.owner != program_id || vault.data_len() < HEADER_LEN {
        return Err(VaultError::BadAccount.into());
    }
    if payer.key == buffer.key || payer.key == vault.key || payer.key == record.key {
        return Err(VaultError::BadAccount.into());
    }
    if scheme == 0 {
        return Err(VaultError::BadScheme.into());
    }
    let seeds: &[&[u8]] = &[RECOVERY_SEED, vault.key.as_ref(), &[bump]];
    let expected = Pubkey::create_program_address(seeds, program_id).map_err(|_| ProgramError::InvalidSeeds)?;
    if expected != *record.key {
        return Err(ProgramError::InvalidSeeds);
    }
    let exists = record.owner == program_id;
    if exists && record.data_len() != RECORD_LEN {
        return Err(VaultError::BadAccount.into());
    }
    if !exists && (*record.owner != system_program::ID || !record.data_is_empty()) {
        return Err(VaultError::BadAccount.into());
    }
    let id = key_state_checks(vault, key, next)?;
    msg!(CHECKS_PASSED);

    // The signature check is last, as in a spend.
    let digest = registration_digest(program_id, vault.key, scheme, &recovery, next);
    if !wots::verify_digest(key, &digest, &buffer.try_borrow_data()?) {
        return Err(VaultError::BadSignature.into());
    }

    rotate_key(vault, &id, next)?;
    let sequence = if exists {
        let d = record.try_borrow_data()?;
        u32::from_le_bytes(d[4..8].try_into().unwrap()).checked_add(1).ok_or(ProgramError::ArithmeticOverflow)?
    } else {
        let need = Rent::get()?.minimum_balance(RECORD_LEN);
        let top_up = need.saturating_sub(record.lamports());
        if top_up > 0 {
            invoke(&system_instruction::transfer(payer.key, record.key, top_up), &[payer.clone(), record.clone(), system.clone()])?;
        }
        invoke_signed(&system_instruction::allocate(record.key, RECORD_LEN as u64), &[record.clone(), system.clone()], &[seeds])?;
        invoke_signed(&system_instruction::assign(record.key, program_id), &[record.clone(), system.clone()], &[seeds])?;
        1
    };
    let slot = solana_program::clock::Clock::get()?.slot;
    record.try_borrow_mut_data()?.copy_from_slice(&encode_record(bump, scheme, sequence, slot, &recovery, &id, vault.key));
    close_buffer(buffer, payer)
}
