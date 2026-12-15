//! OS specific collectors.
//!
//! The real target is Windows (IP Helper API + SetupAPI). A Linux implementation based on
//! `/proc` and `/sys` exists so the engine can be developed and tested on any machine.

use crate::model::{Device, RawSocket};

#[cfg(windows)]
mod windows;
#[cfg(windows)]
use self::windows as imp;

#[cfg(not(windows))]
mod unix;
#[cfg(not(windows))]
use self::unix as imp;

/// Every TCP and UDP socket (IPv4 and IPv6) on the computer with its owning process id.
pub fn sockets() -> anyhow::Result<Vec<RawSocket>> {
    imp::sockets()
}

/// Devices currently present (USB sticks, phones, Bluetooth, HID, network adapters, ...).
pub fn devices() -> anyhow::Result<Vec<Device>> {
    imp::devices()
}

/// Whether we run with administrator rights. Without them Windows hides the owner
/// of some system sockets and the image path of protected processes.
pub fn is_elevated() -> bool {
    imp::is_elevated()
}
