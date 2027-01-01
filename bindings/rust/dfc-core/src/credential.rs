use crate::{Error, ensure_abi, output, status, wipe};
use core::{ffi::c_char, mem::MaybeUninit, ptr::NonNull};
use dfc_core_sys as sys;

/// A key copied from a credential. Its native buffer is wiped on drop.
pub struct CredentialKey(sys::DfcFfiKey);

/// PICC settings copied from a credential. Secret fields are wiped on drop.
pub struct CredentialPiccSettings(sys::DfcFfiPiccSettings);

/// File metadata copied from a credential. Transaction-MAC material is wiped on drop.
pub struct CredentialFile(sys::DfcFfiFile);

/// Optional credential fields that no structure here has, such as the default key
/// of an EV1 and the extensions a later version may add.
///
/// The bytes are opaque and may hold key material. They are wiped on drop.
pub struct CredentialOptionalFields(Vec<u8>);

impl core::ops::Deref for CredentialOptionalFields {
    type Target = [u8];

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl Drop for CredentialOptionalFields {
    fn drop(&mut self) {
        unsafe { sys::dfc_ffi_secure_zero(self.0.as_mut_ptr().cast(), self.0.len()) }
    }
}

impl CredentialKey {
    fn clear(&mut self) {
        wipe(&mut self.0);
    }
}
impl CredentialPiccSettings {
    fn clear(&mut self) {
        wipe(&mut self.0);
    }
}
impl CredentialFile {
    fn clear(&mut self) {
        wipe(&mut self.0);
    }

    /// Returns additional access-right sets in wire order.
    pub fn additional_access_rights(&self) -> Result<&[u16], Error> {
        self.0
            .additional_access_rights
            .get(..usize::from(self.0.additional_access_rights_count))
            .ok_or(Error::InvalidArgument)
    }
}

impl core::ops::Deref for CredentialPiccSettings {
    type Target = sys::DfcFfiPiccSettings;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}
impl core::ops::DerefMut for CredentialPiccSettings {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}
impl Drop for CredentialPiccSettings {
    fn drop(&mut self) {
        self.clear();
    }
}
impl core::ops::Deref for CredentialFile {
    type Target = sys::DfcFfiFile;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}
impl core::ops::DerefMut for CredentialFile {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}
impl Drop for CredentialFile {
    fn drop(&mut self) {
        self.clear();
    }
}

impl core::ops::Deref for CredentialKey {
    type Target = sys::DfcFfiKey;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl Drop for CredentialKey {
    fn drop(&mut self) {
        self.clear();
    }
}

/// Native indices are `uint32_t`; a larger caller index is refused, never wrapped
/// onto a different (valid) entry.
fn native_index(index: usize) -> Result<u32, Error> {
    u32::try_from(index).map_err(|_| Error::InvalidArgument)
}

/// Owned mutable credential model.
///
/// Native storage, including key material, is securely cleared when dropped.
pub struct Credential {
    raw: NonNull<sys::DfcFfiCredential>,
}

// SAFETY: native credential ownership is unique to this wrapper and the C API
// does not retain thread-local pointers into it.
unsafe impl Send for Credential {}

impl Credential {
    /// Creates an empty credential with default card and PICC settings.
    pub fn new() -> Result<Self, Error> {
        ensure_abi()?;
        let mut raw = core::ptr::null_mut();
        status(unsafe { sys::dfc_ffi_credential_new(&mut raw) })?;
        Self::from_raw(raw)
    }

    /// Parses the canonical human-readable credential format.
    pub fn parse_text(text: &str) -> Result<Self, Error> {
        ensure_abi()?;
        let mut raw = core::ptr::null_mut();
        status(unsafe {
            sys::dfc_ffi_credential_parse_text(
                text.as_ptr().cast::<c_char>(),
                text.len(),
                &mut raw,
                core::ptr::null_mut(),
            )
        })?;
        Self::from_raw(raw)
    }

    /// Decodes the current binary credential format.
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        ensure_abi()?;
        let mut raw = core::ptr::null_mut();
        status(unsafe {
            sys::dfc_ffi_credential_decode(
                bytes.as_ptr(),
                bytes.len(),
                &mut raw,
                core::ptr::null_mut(),
            )
        })?;
        Self::from_raw(raw)
    }

    /// Loads either the canonical text or binary credential format.
    pub fn load(bytes: &[u8]) -> Result<Self, Error> {
        ensure_abi()?;
        let mut raw = core::ptr::null_mut();
        status(unsafe {
            sys::dfc_ffi_credential_load(
                bytes.as_ptr(),
                bytes.len(),
                &mut raw,
                core::ptr::null_mut(),
            )
        })?;
        Self::from_raw(raw)
    }

    /// Validates the complete credential model without changing it.
    pub fn validate(&self) -> Result<(), Error> {
        status(unsafe { sys::dfc_ffi_credential_validate(self.raw.as_ptr()) })
    }

    /// Returns a copy of the card identity and version metadata.
    pub fn card(&self) -> Result<sys::DfcFfiCard, Error> {
        let mut value = MaybeUninit::uninit();
        status(unsafe { sys::dfc_ffi_credential_get_card(self.raw.as_ptr(), value.as_mut_ptr()) })?;
        Ok(unsafe { value.assume_init() })
    }

    /// Returns the greatest modeled nonvolatile allocation in bytes.
    pub fn nonvolatile_memory_high_water(&self) -> Result<u32, Error> {
        Ok(self.card()?.nonvolatile_memory_high_water)
    }

    /// Reports whether successful EV2 NonFirst resets the command counter.
    pub fn ev2_nonfirst_resets_command_counter(&self) -> Result<bool, Error> {
        Ok(self.card()?.ev2_nonfirst_resets_command_counter != 0)
    }

    /// Returns the seven bytes that end GetVersion (batch, week and year), when the
    /// credential records them.
    pub fn production_data(&self) -> Result<Option<[u8; 7]>, Error> {
        let card = self.card()?;
        Ok((card.has_production_data != 0).then_some(card.production_data))
    }

    /// Returns a secret-bearing copy of PICC-level settings.
    ///
    /// The returned wrapper wipes its native storage on drop.
    pub fn picc_settings(&self) -> Result<CredentialPiccSettings, Error> {
        let mut value = sys::DfcFfiPiccSettings::default();
        if let Err(error) =
            status(unsafe { sys::dfc_ffi_credential_get_picc(self.raw.as_ptr(), &mut value) })
        {
            wipe(&mut value);
            return Err(error);
        }
        Ok(CredentialPiccSettings(value))
    }

    /// Returns the number of applications in model order.
    pub fn application_count(&self) -> usize {
        unsafe { sys::dfc_ffi_credential_application_count(self.raw.as_ptr()) as usize }
    }

    /// Returns an application by zero-based model index.
    pub fn application(&self, index: usize) -> Result<sys::DfcFfiApplication, Error> {
        let index = native_index(index)?;
        let mut value = MaybeUninit::uninit();
        status(unsafe {
            sys::dfc_ffi_credential_get_application(self.raw.as_ptr(), index, value.as_mut_ptr())
        })?;
        Ok(unsafe { value.assume_init() })
    }

    /// Reports whether the indexed application's master key may delete it.
    pub fn application_delete_with_master(&self, index: usize) -> Result<bool, Error> {
        Ok(self.application(index)?.delete_with_app_master != 0)
    }

    /// Returns the number of files across the PICC and all applications.
    pub fn file_count(&self) -> usize {
        unsafe { sys::dfc_ffi_credential_file_count(self.raw.as_ptr()) as usize }
    }

    /// Returns secret-bearing file metadata by zero-based model index.
    pub fn file(&self, index: usize) -> Result<CredentialFile, Error> {
        let index = native_index(index)?;
        let mut value = sys::DfcFfiFile::default();
        if let Err(error) = status(unsafe {
            sys::dfc_ffi_credential_get_file(self.raw.as_ptr(), index, &mut value)
        }) {
            wipe(&mut value);
            return Err(error);
        }
        Ok(CredentialFile(value))
    }

    /// Copies the stored contents of a file by zero-based model index.
    pub fn file_data(&self, index: usize) -> Result<Vec<u8>, Error> {
        let index = native_index(index)?;
        output(|out, cap, len| unsafe {
            sys::dfc_ffi_credential_get_file_data(self.raw.as_ptr(), index, out, cap, len)
        })
    }

    /// Returns the optional fields that no structure here has.
    ///
    /// A caller that rebuilds a credential from the structures hands them to the
    /// new one with [`Credential::set_optional_fields`], or saving it would lose
    /// them.
    pub fn optional_fields(&self) -> Result<CredentialOptionalFields, Error> {
        output(|out, cap, len| unsafe {
            sys::dfc_ffi_credential_get_optional_fields(self.raw.as_ptr(), out, cap, len)
        })
        .map(CredentialOptionalFields)
    }

    /// Replaces the optional fields with ones read by
    /// [`Credential::optional_fields`]. An empty slice removes them.
    pub fn set_optional_fields(&mut self, fields: &[u8]) -> Result<(), Error> {
        status(unsafe {
            sys::dfc_ffi_credential_set_optional_fields(
                self.raw.as_ptr(),
                fields.as_ptr(),
                fields.len(),
            )
        })
    }

    /// Returns a key from the PICC or an application.
    ///
    /// Use [`dfc_core_sys::DFC_FFI_OWNER_PICC`] for the PICC owner; application
    /// owners are zero-based model indices. The returned wrapper wipes its key
    /// bytes on drop.
    pub fn key(&self, owner: i32, key_set: u32, slot: u32) -> Result<CredentialKey, Error> {
        let mut value = sys::DfcFfiKey::default();
        let result = status(unsafe {
            sys::dfc_ffi_credential_get_key(self.raw.as_ptr(), owner, key_set, slot, &mut value)
        });
        if let Err(error) = result {
            wipe(&mut value);
            return Err(error);
        }
        Ok(CredentialKey(value))
    }

    /// Replaces card identity and version metadata.
    pub fn set_card(&mut self, card: &sys::DfcFfiCard) -> Result<(), Error> {
        status(unsafe { sys::dfc_ffi_credential_set_card(self.raw.as_ptr(), card) })
    }

    /// Replaces PICC-level settings and secrets.
    pub fn set_picc_settings(&mut self, picc: &sys::DfcFfiPiccSettings) -> Result<(), Error> {
        status(unsafe { sys::dfc_ffi_credential_set_picc(self.raw.as_ptr(), picc) })
    }

    /// Appends an application and returns its zero-based model index.
    pub fn add_application(&mut self, application: &sys::DfcFfiApplication) -> Result<u32, Error> {
        let mut index = 0;
        status(unsafe {
            sys::dfc_ffi_credential_add_application(self.raw.as_ptr(), application, &mut index)
        })?;
        Ok(index)
    }

    /// Appends file metadata and returns its zero-based model index.
    pub fn add_file(&mut self, file: &sys::DfcFfiFile) -> Result<u32, Error> {
        let mut index = 0;
        status(unsafe { sys::dfc_ffi_credential_add_file(self.raw.as_ptr(), file, &mut index) })?;
        Ok(index)
    }

    /// Replaces the stored contents of the indexed file.
    pub fn set_file_data(&mut self, index: u32, data: &[u8]) -> Result<(), Error> {
        status(unsafe {
            sys::dfc_ffi_credential_set_file_data(
                self.raw.as_ptr(),
                index,
                data.as_ptr(),
                data.len(),
            )
        })
    }

    /// Replaces one PICC or application key.
    pub fn set_key(
        &mut self,
        owner: i32,
        key_set: u32,
        slot: u32,
        key: &sys::DfcFfiKey,
    ) -> Result<(), Error> {
        status(unsafe {
            sys::dfc_ffi_credential_set_key(self.raw.as_ptr(), owner, key_set, slot, key)
        })
    }

    /// Finalizes construction and validates all cross-field invariants.
    pub fn finish(&mut self) -> Result<(), Error> {
        status(unsafe { sys::dfc_ffi_credential_finish(self.raw.as_ptr(), core::ptr::null_mut()) })
    }

    /// Encodes the credential into the canonical binary representation.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        output(|out, cap, len| unsafe {
            sys::dfc_ffi_credential_encode(self.raw.as_ptr(), out, cap, len)
        })
    }

    /// Renders the canonical human-readable credential representation.
    pub fn write_text(&self) -> Result<String, Error> {
        let bytes = output(|out, cap, len| unsafe {
            sys::dfc_ffi_credential_write_text(self.raw.as_ptr(), out.cast(), cap, len)
        })?;
        match String::from_utf8(bytes) {
            Ok(text) => Ok(text),
            Err(error) => {
                let mut bytes = error.into_bytes();
                bytes.fill(0);
                Err(Error::Native(-1))
            }
        }
    }

    pub(crate) fn from_raw(raw: *mut sys::DfcFfiCredential) -> Result<Self, Error> {
        Ok(Self {
            raw: NonNull::new(raw).ok_or(Error::OutOfMemory)?,
        })
    }

    pub(crate) fn as_ptr(&self) -> *const sys::DfcFfiCredential {
        self.raw.as_ptr()
    }

    pub(crate) fn into_raw(self) -> *mut sys::DfcFfiCredential {
        let raw = self.raw.as_ptr();
        core::mem::forget(self);
        raw
    }
}

impl Drop for Credential {
    fn drop(&mut self) {
        unsafe { sys::dfc_ffi_credential_free(self.raw.as_ptr()) }
    }
}

#[cfg(test)]
mod lifetime_tests {
    use super::*;

    #[test]
    fn secret_bearing_values_clear_their_storage() {
        let mut key = CredentialKey(sys::DfcFfiKey::default());
        key.0.value.fill(0xa1);
        key.clear();
        assert!(key.0.value.iter().all(|byte| *byte == 0));

        let mut picc = CredentialPiccSettings(sys::DfcFfiPiccSettings::default());
        picc.0.proximity_key.fill(0xa2);
        picc.0.virtual_card_select_mac_key.fill(0xa3);
        picc.clear();
        assert!(picc.0.proximity_key.iter().all(|byte| *byte == 0));
        assert!(
            picc.0
                .virtual_card_select_mac_key
                .iter()
                .all(|byte| *byte == 0)
        );

        let mut file = CredentialFile(sys::DfcFfiFile::default());
        file.0.transaction_mac_key.fill(0xa4);
        file.clear();
        assert!(file.0.transaction_mac_key.iter().all(|byte| *byte == 0));
    }

    #[test]
    fn version_seven_policy_fields_are_first_class() {
        let source = include_str!("../tests/fixtures/v8-maximal.dfc");
        let credential = Credential::parse_text(source).expect("v7 maximal credential");
        assert!(
            credential
                .application_delete_with_master(0)
                .expect("application policy")
        );

        let with_rights = source
            .replace(
                "Application 00 File 00 Communication Settings: 03\n",
                "Application 00 File 00 Communication Settings: 83\n",
            )
            .replace(
                "Application 00 File 00 Access Rights: 00 00\n",
                "Application 00 File 00 Access Rights: 00 00\n\
                 Application 00 File 00 Additional Access Rights Count: 2\n\
                 Application 00 File 00 Additional Access Rights 00: EE EE\n\
                 Application 00 File 00 Additional Access Rights 01: 00 00\n",
            );
        let credential = Credential::parse_text(&with_rights).expect("additional rights");
        assert_eq!(
            credential
                .file(1)
                .expect("application file")
                .additional_access_rights()
                .expect("valid count"),
            &[0xeeee, 0x0000]
        );
    }

    #[test]
    fn card_runtime_policies_round_trip() {
        let source = include_str!("../tests/fixtures/v8-maximal.dfc").replace(
            "Card Software Version: 04 01 01 03 00 1A 05\n",
            "Card Software Version: 04 01 01 03 00 1A 05\n\
             Card Nonvolatile Memory High Water: 1536\n\
             Card EV2 NonFirst Resets Command Counter: 1\n",
        );
        let credential = Credential::parse_text(&source).expect("card runtime policies");
        assert_eq!(credential.nonvolatile_memory_high_water(), Ok(1536));
        assert_eq!(credential.ev2_nonfirst_resets_command_counter(), Ok(true));

        let encoded = credential.encode().expect("encode");
        let decoded = Credential::decode(&encoded).expect("decode");
        assert_eq!(decoded.nonvolatile_memory_high_water(), Ok(1536));
        assert_eq!(decoded.ev2_nonfirst_resets_command_counter(), Ok(true));
    }

    #[test]
    fn production_data_round_trips() {
        let plain = include_str!("../tests/fixtures/v8-maximal.dfc");
        let without = Credential::parse_text(plain).expect("maximal");
        assert_eq!(without.production_data(), Ok(None));

        let line = "Card Production Data: A1 B2 C3 D4 E5 32 26\n";
        let at = plain.find("\nPICC ").expect("PICC section") + 1;
        let source = [&plain[..at], line, &plain[at..]].concat();
        let expected = Ok(Some([0xA1, 0xB2, 0xC3, 0xD4, 0xE5, 0x32, 0x26]));
        let credential = Credential::parse_text(&source).expect("production data");
        assert_eq!(credential.production_data(), expected);
        let decoded = Credential::decode(&credential.encode().expect("encode")).expect("decode");
        assert_eq!(decoded.production_data(), expected);
        assert!(decoded.write_text().expect("text").contains(line));
    }
}
