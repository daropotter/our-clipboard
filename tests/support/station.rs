//! A second window station, which has a clipboard of its own. Needs administrator
//! rights, so only a disposable runner can use it.
use std::ptr::{null, null_mut};
use windows_sys::Win32::{
    Foundation::{ERROR_ACCESS_DENIED, GENERIC_ALL, GetLastError},
    System::StationsAndDesktops::{
        CloseDesktop, CloseWindowStation, CreateDesktopW, CreateWindowStationW,
        GetProcessWindowStation, HDESK, HWINSTA, SetProcessWindowStation,
    },
    UI::WindowsAndMessaging::CWF_CREATE_ONLY,
};

pub const DESKTOP: &str = "probe";

pub fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain([0]).collect()
}

pub struct Station(HWINSTA, HDESK);
impl Drop for Station {
    fn drop(&mut self) {
        // SAFETY: both handles were created by this value and are not the process's current ones.
        unsafe {
            if !self.1.is_null() {
                CloseDesktop(self.1);
            }
            CloseWindowStation(self.0);
        }
    }
}

/// Creates the station and one desktop in it. The process is switched to the new
/// station and back, so it must not be listening to its clipboard at that time.
pub fn create_station(name: &str) -> Result<Station, (&'static str, &'static str)> {
    let failure = |step| {
        // SAFETY: called immediately after the failed call.
        let error = unsafe { GetLastError() };
        let category = if error == ERROR_ACCESS_DENIED {
            "access_denied"
        } else {
            "failed_other"
        };
        (step, category)
    };
    let station_name = wide(name);
    // SAFETY: terminated name, default security.
    let station = unsafe {
        CreateWindowStationW(station_name.as_ptr(), CWF_CREATE_ONLY, GENERIC_ALL, null())
    };
    if station.is_null() {
        return Err(failure("station_create"));
    }
    let mut owned = Station(station, null_mut());
    // A desktop can only be created in the process's current station.
    // SAFETY: the original station is restored before returning; one thread does this.
    let original = unsafe { GetProcessWindowStation() };
    if unsafe { SetProcessWindowStation(station) } == 0 {
        return Err(failure("station_select"));
    }
    let desktop_name = wide(DESKTOP);
    // SAFETY: terminated name, no device or mode, default security.
    owned.1 = unsafe {
        CreateDesktopW(
            desktop_name.as_ptr(),
            null(),
            null(),
            0,
            GENERIC_ALL,
            null(),
        )
    };
    let desktop_failure = owned.1.is_null().then(|| failure("desktop_create"));
    // SAFETY: restores the handle obtained above.
    assert!(
        unsafe { SetProcessWindowStation(original) } != 0,
        "original window station could not be restored"
    );
    match desktop_failure {
        Some(error) => Err(error),
        None => Ok(owned),
    }
}
