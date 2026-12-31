use crate::{Policy, Query};
use serde::Deserialize;
use std::{panic::catch_unwind, ptr, slice};

const LIMIT: usize = 1 << 20;
const ARGUMENT: i32 = -1;
const INVALID: i32 = -2;
const SHORT: i32 = -3;
const INTERNAL: i32 = -4;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    policy: Policy,
    query: Query,
}

fn preview(input: &[u8]) -> Result<Vec<u8>, i32> {
    let request: Request = serde_json::from_slice(input).map_err(|_| INVALID)?;
    let decision = request
        .policy
        .evaluate(&request.query)
        .map_err(|_| INVALID)?;
    serde_json::to_vec(&decision).map_err(|_| INTERNAL)
}

/// Check a complete portable document before a native client decodes it.
///
/// # Safety
/// Input must be readable for `len` initialized bytes for this call.
#[no_mangle]
pub unsafe extern "C" fn flow_routes_validate_v1(input: *const u8, len: usize) -> i32 {
    if input.is_null() || len == 0 || len > crate::transfer::LIMIT {
        return ARGUMENT;
    }
    // SAFETY: above length check and the caller's borrowed buffer contract.
    match catch_unwind(|| {
        crate::transfer::Document::parse(unsafe { slice::from_raw_parts(input, len) })
    }) {
        Ok(Ok(_)) => 0,
        Ok(Err(_)) => INVALID,
        Err(_) => INTERNAL,
    }
}

/// See `include/flow_policy.h`. No heap ownership crosses the ABI.
///
/// # Safety
/// Input must be readable for `len` initialized bytes; output must be writable
/// for `capacity` bytes. The caller owns both buffers throughout the call.
#[no_mangle]
pub unsafe extern "C" fn flow_policy_preview_v1(
    input: *const u8,
    len: usize,
    output: *mut u8,
    capacity: usize,
) -> i32 {
    if input.is_null() || output.is_null() || len == 0 || len > LIMIT {
        return ARGUMENT;
    }
    // The borrowed input is no longer live when the result is copied.
    let result = catch_unwind(|| preview(unsafe { slice::from_raw_parts(input, len) }));
    match result {
        Ok(Ok(bytes)) if bytes.len() > capacity => SHORT,
        Ok(Ok(bytes)) => {
            // SAFETY: the result is a separate allocation and fits in output.
            unsafe { ptr::copy_nonoverlapping(bytes.as_ptr(), output, bytes.len()) };
            bytes.len() as i32
        }
        Ok(Err(code)) => code,
        Err(_) => INTERNAL,
    }
}
