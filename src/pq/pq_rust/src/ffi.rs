// Copyright (c) 2026, The Veylorah Project
//
// C interface. Declarations are in veylorah_pq.h; keep the two in step.
//
// Every function returns 0 on success and a `Reject` code otherwise, validates its
// pointers, never unwinds into the caller and never writes to `out` unless it returns 0.
use super::*;
use std::panic::catch_unwind;

/// Public values of a frame, as laid out for C.
#[repr(C)]
pub struct VeyPqPublic {
    pub root: [u8; 32],
    pub tags: [[u8; 32]; 2],
    pub outputs: [[u8; 32]; 2],
    pub fee: u64,
}
const _: () = assert!(size_of::<VeyPqPublic>() == 168 && align_of::<VeyPqPublic>() == 8);

fn code(r: Result<(), Reject>) -> i32 {
    match r {
        Ok(()) => 0,
        Err(e) => e as i32,
    }
}
fn store(out: *mut VeyPqPublic, p: PublicFields) {
    // SAFETY: the caller checked `out` for null; C guarantees it points to a VeyPqPublic.
    unsafe {
        out.write(VeyPqPublic {
            root: p.root,
            tags: p.tags,
            outputs: p.outputs,
            fee: p.fee,
        })
    }
}
/// SAFETY: `ptr` must be valid for `len` bytes when it is not null.
unsafe fn slice<'a>(ptr: *const u8, len: usize) -> Option<&'a [u8]> {
    if ptr.is_null() || len > isize::MAX as usize {
        return None;
    }
    Some(unsafe { std::slice::from_raw_parts(ptr, len) })
}
/// SAFETY: `ptr` must be valid for N bytes when it is not null.
unsafe fn array<'a, const K: usize>(ptr: *const u8) -> Option<&'a [u8; K]> {
    unsafe { slice(ptr, K) }.map(|s| s.try_into().unwrap())
}

/// Exact frame length for a profile byte, or 0 if the profile is unknown.
#[unsafe(no_mangle)]
pub extern "C" fn vey_pq_frame_len(profile: u8) -> usize {
    Profile::from_byte(profile).map_or(0, Profile::frame_len)
}

/// Header checks only; fills `out` with the public values. Does not check the proof.
///
/// # Safety
/// `network` must point to 8 bytes, `frame` to `len` bytes and `out` to a VeyPqPublic.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vey_pq_parse_public(
    profile: u8,
    network: *const u8,
    frame: *const u8,
    len: usize,
    out: *mut VeyPqPublic,
) -> i32 {
    let run = || -> Result<PublicFields, Reject> {
        let profile = Profile::from_byte(profile).ok_or(Reject::Argument)?;
        let network = unsafe { array::<NETWORK_TAG_LEN>(network) }.ok_or(Reject::Argument)?;
        let frame = unsafe { slice(frame, len) }.ok_or(Reject::Argument)?;
        if out.is_null() {
            return Err(Reject::Argument);
        }
        parse_public(profile, network, frame)
    };
    code(
        catch_unwind(run)
            .unwrap_or(Err(Reject::Internal))
            .map(|p| store(out, p)),
    )
}

/// Full verification of one frame. Returns 0 only if the frame has the exact length of the
/// profile, carries the given network tag, is canonically encoded and its proof verifies.
/// `out` may be null; if it is not, it receives the public values on success.
///
/// # Safety
/// `network` must point to 8 bytes, `frame` to `len` bytes and `out`, if not null, to a
/// VeyPqPublic.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vey_pq_verify(
    profile: u8,
    network: *const u8,
    frame: *const u8,
    len: usize,
    out: *mut VeyPqPublic,
) -> i32 {
    let run = || -> Result<PublicFields, Reject> {
        let profile = Profile::from_byte(profile).ok_or(Reject::Argument)?;
        let network = unsafe { array::<NETWORK_TAG_LEN>(network) }.ok_or(Reject::Argument)?;
        let frame = unsafe { slice(frame, len) }.ok_or(Reject::Argument)?;
        verify_frame(profile, network, frame)
    };
    code(catch_unwind(run).unwrap_or(Err(Reject::Internal)).map(|p| {
        if !out.is_null() {
            store(out, p)
        }
    }))
}

/// out = H(left, right, 6), the parent of two note-tree nodes.
///
/// # Safety
/// `left`, `right` and `out` must each point to 32 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vey_pq_tree_parent(
    left: *const u8,
    right: *const u8,
    out: *mut u8,
) -> i32 {
    let run = || -> Result<Digest, Reject> {
        let left = unsafe { array::<32>(left) }.ok_or(Reject::Argument)?;
        let right = unsafe { array::<32>(right) }.ok_or(Reject::Argument)?;
        if out.is_null() {
            return Err(Reject::Argument);
        }
        tree_parent(left, right).ok_or(Reject::Header)
    };
    code(
        catch_unwind(run)
            .unwrap_or(Err(Reject::Internal))
            .map(|d| unsafe { out.copy_from_nonoverlapping(d.as_ptr(), 32) }),
    )
}

/// out = H(opening, limbs(amount), 4), the leaf of a note with a public amount.
///
/// # Safety
/// `opening` and `out` must each point to 32 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vey_pq_note_leaf(opening: *const u8, amount: u64, out: *mut u8) -> i32 {
    let run = || -> Result<Digest, Reject> {
        let opening = unsafe { array::<32>(opening) }.ok_or(Reject::Argument)?;
        if out.is_null() {
            return Err(Reject::Argument);
        }
        note_leaf(opening, amount).ok_or(Reject::Header)
    };
    code(
        catch_unwind(run)
            .unwrap_or(Err(Reject::Internal))
            .map(|d| unsafe { out.copy_from_nonoverlapping(d.as_ptr(), 32) }),
    )
}

/// Checks, in the library as it was built and linked, that a panic is caught and comes back
/// as a rejection. Returns 0 if it does. The node calls this once before it enables PQ
/// payments: a build that aborts on panic would let one malformed frame stop the node, and
/// such a build stops here instead, at start-up.
#[unsafe(no_mangle)]
pub extern "C" fn vey_pq_selftest() -> i32 {
    let probe = || -> Result<PublicFields, Reject> {
        // resume_unwind raises a panic without running the panic hook, so nothing is printed.
        std::panic::resume_unwind(Box::new(()))
    };
    match catch_unwind(probe).unwrap_or(Err(Reject::Internal)) {
        Err(Reject::Internal) => 0,
        _ => Reject::Internal as i32,
    }
}
