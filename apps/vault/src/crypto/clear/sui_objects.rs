//! Verify host-supplied Sui objects against the transaction (spec §1.5.1).
//!
//! The host may send the BCS of objects the transaction references by
//! `ObjectReference` (owned / immutable inputs, receiving inputs, gas coins).
//! An object is accepted only if
//!   - its BCS decodes and re-encodes byte-for-byte,
//!   - `Object::digest()` (Blake2b-256 over `"Object::" || BCS(object)`) equals the reference's digest, and
//!   - its id and version equal the reference's.
//! Anything else (unknown id, duplicate, wrong digest / version) is an attack,
//! not a degraded mode: the whole request is refused (`object_mismatch`).
//!
//! The digest commits to the full object, so a verified object's type,
//! owner and contents (e.g. a coin's balance) are as trustworthy as the
//! reference the user signs.

use std::collections::BTreeMap;
use std::convert::TryInto;

use sui_sdk_types::{Address, Object, ObjectData, ObjectReference, Owner, StructTag, TypeTag};

use super::sui_ptb::SuiClearError;

#[derive(Debug, Clone)]
pub struct VerifiedObject {
    pub object: Object,
    /// Move type (None for a package).
    pub type_: Option<StructTag>,
    /// `Coin<T>`: (T, balance).
    pub coin: Option<(TypeTag, u64)>,
    /// `0x3::staking_pool::StakedSui`: principal in MIST.
    pub staked_principal: Option<u64>,
}

impl VerifiedObject {
    pub fn owner(&self) -> &Owner { self.object.owner() }
}

/// Synthetic "coin reservation" reference (address-balance withdrawal
/// disguised as an owned object): version 0 and digest bytes 12..32 = 0xac.
/// Returns (reserved amount, epoch).
pub fn coin_reservation(r: &ObjectReference) -> Option<(u64, u32)> {
    let d = r.digest().inner();
    if r.version() == 0 && d[12..].iter().all(|&b| b == 0xac) {
        let amt = u64::from_le_bytes(d[0..8].try_into().unwrap());
        let epoch = u32::from_le_bytes(d[8..12].try_into().unwrap());
        Some((amt, epoch))
    } else {
        None
    }
}

/// Parse a `StakedSui` object's contents: id (32), pool_id (32),
/// stake_activation_epoch (u64), principal: Balance<SUI> (u64).
fn staked_principal(t: &StructTag, contents: &[u8]) -> Option<u64> {
    if t != &StructTag::staked_sui() || contents.len() != 32 + 32 + 8 + 8 {
        return None;
    }
    Some(u64::from_le_bytes(contents[72..80].try_into().unwrap()))
}

/// Verify every host object against `refs` (all object references in the
/// tx: inputs and gas). Returns the verified objects keyed by id.
pub fn verify_objects(
    refs: &[ObjectReference],
    objects_bcs: &[Vec<u8>],
) -> Result<BTreeMap<Address, VerifiedObject>, SuiClearError> {
    let mut out = BTreeMap::new();
    for (i, bytes) in objects_bcs.iter().enumerate() {
        let object: Object = bcs::from_bytes(bytes)
            .map_err(|_| SuiClearError::ObjectMismatch(format!("object {} does not decode", i)))?;
        let again =
            bcs::to_bytes(&object).map_err(|_| SuiClearError::ObjectMismatch(format!("object {}", i)))?;
        if &again != bytes {
            return Err(SuiClearError::ObjectMismatch(format!("object {} is not canonical BCS", i)));
        }
        let id = object.object_id();
        let r = refs
            .iter()
            .find(|r| r.object_id() == &id)
            .ok_or_else(|| SuiClearError::ObjectMismatch(format!("object {} not referenced by tx", id)))?;
        if r.version() != object.version() {
            return Err(SuiClearError::ObjectMismatch(format!("object {} version mismatch", id)));
        }
        if r.digest() != &object.digest() {
            return Err(SuiClearError::ObjectMismatch(format!("object {} digest mismatch", id)));
        }
        if out.contains_key(&id) {
            return Err(SuiClearError::ObjectMismatch(format!("object {} sent twice", id)));
        }
        let (type_, coin, staked) = match object.data() {
            ObjectData::Struct(s) => {
                let t = s.object_type().clone();
                let coin = sui_sdk_types::framework::Coin::try_from_object(&object)
                    .map(|c| (c.coin_type().clone(), c.balance()));
                let staked = staked_principal(&t, s.contents());
                (Some(t), coin, staked)
            }
            _ => (None, None, None),
        };
        out.insert(id, VerifiedObject { object, type_, coin, staked_principal: staked });
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use sui_sdk_types::{Digest, MoveStruct};

    use super::*;

    fn coin_obj(id: Address, balance: u64) -> Object {
        let mut contents = id.inner().to_vec();
        contents.extend_from_slice(&balance.to_le_bytes());
        let ms = MoveStruct::new(StructTag::gas_coin(), true, 3, contents).unwrap();
        Object::new(ObjectData::Struct(ms), Owner::Address(Address::ZERO), Digest::ZERO, 0)
    }

    #[test]
    fn test_verify_ok_and_mismatch() {
        let id = Address::new([9; 32]);
        let o = coin_obj(id, 42);
        let good = ObjectReference::new(id, 3, o.digest());
        let bytes = bcs::to_bytes(&o).unwrap();
        let m = verify_objects(&[good.clone()], &[bytes.clone()]).unwrap();
        assert_eq!(m[&id].coin.as_ref().unwrap().1, 42);

        let wrong_version = ObjectReference::new(id, 4, o.digest());
        assert!(verify_objects(&[wrong_version], &[bytes.clone()]).is_err());
        let wrong_digest = ObjectReference::new(id, 3, Digest::new([1; 32]));
        assert!(verify_objects(&[wrong_digest], &[bytes.clone()]).is_err());
        let mut trailing = bytes.clone();
        trailing.push(0);
        assert!(verify_objects(&[good], &[trailing]).is_err());
    }

    #[test]
    fn test_coin_reservation_detection() {
        let r = ObjectReference::coin_reservation(&StructTag::sui(), 77, 5, Digest::ZERO, Address::ZERO);
        assert_eq!(coin_reservation(&r), Some((77, 5)));
        let o = ObjectReference::new(Address::ZERO, 0, Digest::ZERO);
        assert_eq!(coin_reservation(&o), None);
    }
}
