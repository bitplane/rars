use core::ffi::c_void;
use core::ptr::{null, null_mut};
use std::os::windows::io::AsRawHandle;

/// Keeps NTFS from filling gaps in `file` with zeros. Refused where there are no sparse files.
pub(crate) fn set_sparse(file: &std::fs::File) -> std::io::Result<()> {
    const FSCTL_SET_SPARSE: u32 = 0x0009_00C4;

    #[link(name = "kernel32")]
    unsafe extern "system" {
        #[link_name = "DeviceIoControl"]
        fn device_io_control(
            device: *mut c_void,
            code: u32,
            input: *const c_void,
            input_len: u32,
            output: *mut c_void,
            output_len: u32,
            returned: *mut u32,
            overlapped: *mut c_void,
        ) -> i32;
    }

    let mut returned = 0;
    // SAFETY: `file` keeps the handle open for the call, both buffers are
    // empty, and `returned` is only written before the call returns, as no
    // file here is opened for overlapped I/O.
    let done = unsafe {
        device_io_control(
            file.as_raw_handle(),
            FSCTL_SET_SPARSE,
            null(),
            0,
            null_mut(),
            0,
            &mut returned,
            null_mut(),
        )
    };
    if done == 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}
