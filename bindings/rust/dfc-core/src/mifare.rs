//! MIFARE Classic, Mini, Ultralight, Plus and Ultimate Magic cards, both sides.
//!
//! [`MifareCard`] acts as a card and [`MifareReader`] talks to one. A library built
//! without MIFARE reports no types and answers [`Error::Unsupported`]. The `mifare`
//! feature builds the bundled library with every card.

use crate::{Error, RandomContext, ensure_abi, random_callback, status};
use core::ptr::NonNull;
use dfc_core_sys as sys;

macro_rules! numbered {
    ($(#[$meta:meta])* $name:ident { $($(#[$doc:meta])* $variant:ident = $value:ident,)+ }) => {
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        #[repr(u32)]
        pub enum $name {
            $($(#[$doc])* $variant = sys::$value,)+
        }

        impl $name {
            /// Every value, in numeric order.
            pub const ALL: &'static [Self] = &[$(Self::$variant,)+];
        }
    };
}

numbered! {
    /// The kind of card to be, or to talk to.
    MifareType {
        /// MIFARE Mini.
        Mini = DFC_FFI_MIFARE_MINI,
        /// MIFARE Classic 1K.
        Classic1K = DFC_FFI_MIFARE_CLASSIC_1K,
        /// MIFARE Classic 4K.
        Classic4K = DFC_FFI_MIFARE_CLASSIC_4K,
        /// Original Ultralight.
        Ultralight = DFC_FFI_MIFARE_ULTRALIGHT,
        /// Ultralight C.
        UltralightC = DFC_FFI_MIFARE_ULTRALIGHT_C,
        /// Ultralight EV1.
        UltralightEv1 = DFC_FFI_MIFARE_ULTRALIGHT_EV1,
        /// Ultralight AES.
        UltralightAes = DFC_FFI_MIFARE_ULTRALIGHT_AES,
        /// MIFARE Plus.
        Plus = DFC_FFI_MIFARE_PLUS,
        /// Ultimate Magic Card.
        Gen4 = DFC_FFI_MIFARE_GEN4,
    }
}

numbered! {
    /// One reader operation. `ffi/dfc_ffi_mifare.h` says what each one takes.
    MifareOp {
        /// Look for a card.
        Select = DFC_FFI_MIFARE_OP_SELECT,
        /// Halt the card.
        Halt = DFC_FFI_MIFARE_OP_HALT,
        /// Read blocks or pages.
        Read = DFC_FFI_MIFARE_OP_READ,
        /// Write a block or page.
        Write = DFC_FFI_MIFARE_OP_WRITE,
        /// Authenticate with a key.
        Login = DFC_FFI_MIFARE_OP_LOGIN,
        /// Add to a value or counter.
        Increment = DFC_FFI_MIFARE_OP_INCREMENT,
        /// Take from a value.
        Decrement = DFC_FFI_MIFARE_OP_DECREMENT,
        /// Load a value into the transfer buffer.
        Restore = DFC_FFI_MIFARE_OP_RESTORE,
        /// Store the transfer buffer.
        Transfer = DFC_FFI_MIFARE_OP_TRANSFER,
        /// Set Classic EV1 load modulation.
        Modulation = DFC_FFI_MIFARE_OP_MODULATION,
        /// Gen 1a backdoor.
        Unlock = DFC_FFI_MIFARE_OP_UNLOCK,
        /// Read a run of pages.
        FastRead = DFC_FFI_MIFARE_OP_FAST_READ,
        /// Ultralight password login.
        Password = DFC_FFI_MIFARE_OP_PASSWORD,
        /// Read the version.
        Version = DFC_FFI_MIFARE_OP_VERSION,
        /// Read the originality signature.
        ReadSignature = DFC_FFI_MIFARE_OP_READ_SIGNATURE,
        /// Read a counter.
        ReadCounter = DFC_FFI_MIFARE_OP_READ_COUNTER,
        /// Check a counter's tearing flag.
        CheckTearing = DFC_FFI_MIFARE_OP_CHECK_TEARING,
        /// Select a virtual card.
        SelectVirtualCard = DFC_FFI_MIFARE_OP_SELECT_VIRTUAL_CARD,
        /// Write part of the signature.
        WriteSignature = DFC_FFI_MIFARE_OP_WRITE_SIGNATURE,
        /// Lock or unlock the signature.
        LockSignature = DFC_FFI_MIFARE_OP_LOCK_SIGNATURE,
        /// Start ISO-DEP on a Plus.
        Activate = DFC_FFI_MIFARE_OP_ACTIVATE,
        /// End ISO-DEP.
        Deselect = DFC_FFI_MIFARE_OP_DESELECT,
        /// Any other message over ISO-DEP.
        Message = DFC_FFI_MIFARE_OP_MESSAGE,
        /// Write a Plus level 0 block.
        Personalize = DFC_FFI_MIFARE_OP_PERSONALIZE,
        /// Commit a Plus personalization.
        Commit = DFC_FFI_MIFARE_OP_COMMIT,
        /// Magic card settings.
        Settings = DFC_FFI_MIFARE_OP_SETTINGS,
    }
}

/// How a specimen differs from the usual silicon.
pub mod behavior {
    use dfc_core_sys as sys;

    macro_rules! bits {
        ($($name:ident = $value:ident;)+) => {
            $(
                #[doc = concat!("`", stringify!($value), "` of the C header.")]
                pub const $name: u32 = sys::$value;
            )+
        };
    }

    bits! {
        WEAK_NONCE = DFC_FFI_MIFARE_WEAK_NONCE;
        STATIC_NONCE = DFC_FFI_MIFARE_STATIC_NONCE;
        READABLE_KEY_B_HAS_ACCESS = DFC_FFI_MIFARE_READABLE_KEY_B_HAS_ACCESS;
        CHALLENGE_PAST_END = DFC_FFI_MIFARE_CHALLENGE_PAST_END;
        SET_MOD_TYPE = DFC_FFI_MIFARE_SET_MOD_TYPE;
        REFUSES_FAILED_LOGIN = DFC_FFI_MIFARE_REFUSES_FAILED_LOGIN;
        IGNORES_UNKNOWN_COMMANDS = DFC_FFI_MIFARE_IGNORES_UNKNOWN_COMMANDS;
        HAS_LEVEL2 = DFC_FFI_MIFARE_HAS_LEVEL2;
        REFUSES_READ_SIGNATURE = DFC_FFI_MIFARE_REFUSES_READ_SIGNATURE;
        FULL_COUNTER_TAKES_ZERO = DFC_FFI_MIFARE_FULL_COUNTER_TAKES_ZERO;
        REFUSES_WITH_5 = DFC_FFI_MIFARE_REFUSES_WITH_5;
        GEN1A_BACKDOOR = DFC_FFI_MIFARE_GEN1A_BACKDOOR;
        SILENT_ON_DAMAGE = DFC_FFI_MIFARE_SILENT_ON_DAMAGE;
        HAS_BACKDOOR_KEY = DFC_FFI_MIFARE_HAS_BACKDOOR_KEY;
        HIDDEN_SECTORS = DFC_FFI_MIFARE_HIDDEN_SECTORS;
        LOOSE_OPCODES = DFC_FFI_MIFARE_LOOSE_OPCODES;
        REFUSES_IN_CLEAR = DFC_FFI_MIFARE_REFUSES_IN_CLEAR;
        FM11RF32N = DFC_FFI_MIFARE_FM11RF32N;
        SAK_IN_CASCADE = DFC_FFI_MIFARE_SAK_IN_CASCADE;
    }
}

fn ensure_mifare_abi() -> Result<(), Error> {
    ensure_abi()?;
    let actual = unsafe { sys::dfc_ffi_mifare_abi_version() };
    if actual != sys::DFC_FFI_MIFARE_ABI_VERSION {
        return Err(Error::AbiMismatch {
            expected: sys::DFC_FFI_MIFARE_ABI_VERSION,
            actual,
        });
    }
    Ok(())
}

fn types_in(bits: u32) -> Vec<MifareType> {
    MifareType::ALL
        .iter()
        .copied()
        .filter(|kind| bits >> *kind as u32 & 1 != 0)
        .collect()
}

/// The types this library can act as.
pub fn mifare_types() -> Vec<MifareType> {
    types_in(unsafe { sys::dfc_ffi_mifare_types() })
}

/// The types this library can talk to.
pub fn mifare_reader_types() -> Vec<MifareType> {
    types_in(unsafe { sys::dfc_ffi_mifare_reader_types() })
}

/// What a credential file holds, from its first octets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CredentialFileInfo {
    /// Whether it is the text encoding.
    pub is_text: bool,
    /// Format version.
    pub version: u8,
    /// The value that the credential format lists.
    pub card_type: u8,
}

/// Identifies a credential file, DESFire ones included, from its first octets.
pub fn probe_credential_file(head: &[u8]) -> Result<CredentialFileInfo, Error> {
    ensure_mifare_abi()?;
    let mut info = sys::DfcFfiFileInfo::default();
    let result = unsafe { sys::dfc_ffi_mifare_probe_file(head.as_ptr(), head.len(), &mut info) };
    // Unsupported still says what was read.
    if result != sys::DFC_FFI_MODEL_UNSUPPORTED as i32 {
        status(result)?;
    }
    Ok(CredentialFileInfo {
        is_text: info.is_text != 0,
        version: info.version,
        card_type: info.card_type,
    })
}

/// Reads an output whose size a first call reports.
fn sized(call: impl Fn(*mut u8, usize, *mut usize) -> i32) -> Result<Vec<u8>, Error> {
    let mut length = 0;
    let first = call(core::ptr::null_mut(), 0, &mut length);
    if first != sys::DFC_FFI_BUFFER_TOO_SMALL {
        status(first)?;
    }
    let mut output = vec![0; length];
    if length != 0 {
        status(call(output.as_mut_ptr(), output.len(), &mut length))?;
    }
    output.truncate(length);
    Ok(output)
}

/// A frame as on air. A frame of zero bits is silence.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MifareFrame {
    /// The octets, `(bits + 7) / 8` of them.
    pub data: Vec<u8>,
    /// One bit for each whole octet, the first in the top bit. `None` means that the
    /// radio already checked it, which only a reader takes.
    pub parity: Option<Vec<u8>>,
    /// Data bits, without parity.
    pub bits: usize,
}

impl MifareFrame {
    /// Refuses a frame shorter than `bits` would make native code read.
    fn check(&self) -> Result<(), Error> {
        let short_parity = self
            .parity
            .as_ref()
            .is_some_and(|parity| parity.len() < (self.bits / 8).div_ceil(8));
        if self.data.len() < self.bits.div_ceil(8) || short_parity {
            return Err(Error::InvalidArgument);
        }
        Ok(())
    }

    fn parity_pointer(&self) -> *const u8 {
        self.parity
            .as_ref()
            .map_or(core::ptr::null(), |parity| parity.as_ptr())
    }

    /// Takes a frame that native code wrote.
    fn received(mut data: Vec<u8>, mut parity: Vec<u8>, bits: usize) -> Self {
        data.truncate(bits.div_ceil(8));
        parity.truncate((bits / 8).div_ceil(8));
        Self {
            data,
            parity: Some(parity),
            bits,
        }
    }
}

fn frame_buffers() -> (Vec<u8>, Vec<u8>) {
    let capacity = unsafe { sys::dfc_ffi_mifare_frame_capacity() };
    (vec![0; capacity], vec![0; capacity.div_ceil(8)])
}

/// What a card is made of. Everything is copied.
#[derive(Debug, Clone)]
pub struct MifareCardOptions<'a> {
    /// The card to be.
    pub kind: MifareType,
    /// Its blocks or pages in order, keys included.
    pub image: &'a [u8],
    /// 4 or 7 octets.
    pub uid: &'a [u8],
    /// Two octets in transmission order.
    pub atqa: [u8; 2],
    /// Select acknowledge. A Plus derives its own.
    pub sak: u8,
    /// What a card keeps outside its blocks or pages.
    pub record: Option<&'a [u8]>,
    /// Bits of [`behavior`].
    pub behavior: u32,
    /// For a login with key A.
    pub static_nonce: u32,
    /// For a login with key B.
    pub static_nonce_b: u32,
    /// Plus only. Empty selects a default.
    pub ats: &'a [u8],
    /// With [`behavior::HAS_BACKDOOR_KEY`].
    pub backdoor_key: [u8; 6],
    /// One per sector of a Classic with predictable nested challenges.
    pub nested_seeds: &'a [u16],
}

impl<'a> MifareCardOptions<'a> {
    /// A card with nothing but its type and contents.
    pub fn new(kind: MifareType, image: &'a [u8]) -> Self {
        Self {
            kind,
            image,
            uid: &[],
            atqa: [0; 2],
            sak: 0,
            record: None,
            behavior: 0,
            static_nonce: 0,
            static_nonce_b: 0,
            ats: &[],
            backdoor_key: [0; 6],
            nested_seeds: &[],
        }
    }
}

/// A card in process.
pub struct MifareCard {
    raw: NonNull<sys::DfcFfiMifare>,
    // Keeps the callback context alive for as long as native code may use it.
    _random: Option<Box<RandomContext>>,
}

// SAFETY: the handle is uniquely owned, operations that change it require `&mut self`,
// and the retained random callback is required to be `Send`.
unsafe impl Send for MifareCard {}

fn context_pointer(random: &mut Option<Box<RandomContext>>) -> *mut core::ffi::c_void {
    random
        .as_deref_mut()
        .map_or(core::ptr::null_mut(), |context| {
            (context as *mut RandomContext).cast()
        })
}

impl MifareCard {
    /// Makes a card that draws from the operating system.
    pub fn new(options: &MifareCardOptions<'_>) -> Result<Self, Error> {
        Self::create(options, None)
    }

    /// Makes a card with a random source of the caller's, for deterministic tests.
    pub fn with_random<F>(options: &MifareCardOptions<'_>, random: F) -> Result<Self, Error>
    where
        F: FnMut(usize) -> Vec<u8> + Send + 'static,
    {
        Self::create(
            options,
            Some(Box::new(RandomContext {
                source: Box::new(random),
            })),
        )
    }

    fn create(
        options: &MifareCardOptions<'_>,
        mut random: Option<Box<RandomContext>>,
    ) -> Result<Self, Error> {
        ensure_mifare_abi()?;
        let mut native = sys::DfcFfiMifareOptions {
            type_: options.kind as u32,
            behavior: options.behavior,
            static_nonce: options.static_nonce,
            static_nonce_b: options.static_nonce_b,
            atqa: options.atqa,
            sak: options.sak,
            backdoor_key: options.backdoor_key,
            image: options.image.as_ptr(),
            image_length: options.image.len(),
            ..Default::default()
        };
        if options.uid.len() > native.uid.len() || options.ats.len() > native.ats.len() {
            return Err(Error::InvalidArgument);
        }
        native.uid[..options.uid.len()].copy_from_slice(options.uid);
        native.uid_length = options.uid.len() as u8;
        native.ats[..options.ats.len()].copy_from_slice(options.ats);
        if let Some(record) = options.record {
            native.record = record.as_ptr();
            native.record_length = record.len();
        }
        if !options.nested_seeds.is_empty() {
            native.nested_seeds = options.nested_seeds.as_ptr();
            native.nested_seed_count = options.nested_seeds.len();
        }
        if random.is_some() {
            native.random = Some(random_callback);
            native.random_context = context_pointer(&mut random);
        }
        let mut raw = core::ptr::null_mut();
        status(unsafe { sys::dfc_ffi_mifare_create(&native, &mut raw) })?;
        Ok(Self {
            raw: NonNull::new(raw).ok_or(Error::OutOfMemory)?,
            _random: random,
        })
    }

    /// The card in a text or binary credential file.
    pub fn load(content: &[u8]) -> Result<Self, Error> {
        ensure_mifare_abi()?;
        let mut raw = core::ptr::null_mut();
        status(unsafe {
            sys::dfc_ffi_mifare_load(
                content.as_ptr(),
                content.len(),
                None,
                core::ptr::null_mut(),
                &mut raw,
                core::ptr::null_mut(),
            )
        })?;
        Ok(Self {
            raw: NonNull::new(raw).ok_or(Error::OutOfMemory)?,
            _random: None,
        })
    }

    /// The type the card was made as.
    pub fn card_type(&self) -> Result<MifareType, Error> {
        let mut kind = 0;
        status(unsafe { sys::dfc_ffi_mifare_type(self.raw.as_ptr(), &mut kind) })?;
        MifareType::ALL
            .get(kind as usize)
            .copied()
            .ok_or(Error::InvalidArgument)
    }

    /// Answers one frame of a reader. Silence is a frame of zero bits.
    pub fn exchange(&mut self, request: &MifareFrame) -> Result<MifareFrame, Error> {
        request.check()?;
        let (mut reply, mut parity) = frame_buffers();
        let mut bits = 0;
        status(unsafe {
            sys::dfc_ffi_mifare_exchange(
                self.raw.as_ptr(),
                request.data.as_ptr(),
                request.parity_pointer(),
                request.bits,
                reply.as_mut_ptr(),
                parity.as_mut_ptr(),
                reply.len(),
                &mut bits,
            )
        })?;
        Ok(MifareFrame::received(reply, parity, bits))
    }

    /// Takes the field away.
    pub fn field_off(&mut self) -> Result<(), Error> {
        status(unsafe { sys::dfc_ffi_mifare_field_off(self.raw.as_ptr()) })
    }

    /// The blocks or pages as they stand.
    pub fn export_image(&self) -> Result<Vec<u8>, Error> {
        sized(|out, capacity, length| unsafe {
            sys::dfc_ffi_mifare_export_image(self.raw.as_ptr(), out, capacity, length)
        })
    }

    /// The record as it stands, empty for cards that keep none.
    pub fn export_record(&self) -> Result<Vec<u8>, Error> {
        sized(|out, capacity, length| unsafe {
            sys::dfc_ffi_mifare_export_record(self.raw.as_ptr(), out, capacity, length)
        })
    }

    /// A binary credential file of the card as it stands.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        sized(|out, capacity, length| unsafe {
            sys::dfc_ffi_mifare_encode(self.raw.as_ptr(), out, capacity, length)
        })
    }

    /// A text credential file of the card as it stands.
    pub fn write_text(&self) -> Result<String, Error> {
        let text = sized(|out, capacity, length| unsafe {
            sys::dfc_ffi_mifare_write_text(self.raw.as_ptr(), out.cast(), capacity, length)
        })?;
        String::from_utf8(text).map_err(|_| Error::InvalidArgument)
    }
}

impl Drop for MifareCard {
    fn drop(&mut self) {
        unsafe { sys::dfc_ffi_mifare_free(self.raw.as_ptr()) };
    }
}

/// What selection learns of a card.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MifareIdentity {
    /// 4, 7 or 10 octets.
    pub uid: Vec<u8>,
    /// Two octets in transmission order.
    pub atqa: [u8; 2],
    /// Select acknowledge.
    pub sak: u8,
}

/// One operation and what it takes. Unused fields stay zero or empty.
#[derive(Debug, Clone, Copy)]
pub struct MifareOperation<'a> {
    /// What to do.
    pub op: MifareOp,
    /// Block, page or key number.
    pub address: u32,
    /// How many blocks or pages.
    pub count: u32,
    /// For value operations.
    pub amount: u32,
    /// Variant of the operation.
    pub option: u32,
    /// Key or password.
    pub key: &'a [u8],
    /// A challenge nobody can predict, for a login.
    pub random: &'a [u8],
    /// What to write or send.
    pub data: &'a [u8],
}

impl MifareOperation<'_> {
    /// An operation with nothing set.
    pub fn new(op: MifareOp) -> Self {
        Self {
            op,
            address: 0,
            count: 0,
            amount: 0,
            option: 0,
            key: &[],
            random: &[],
            data: &[],
        }
    }
}

/// Why a reader operation failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MifareError {
    /// Local or native-library failure.
    Dfc(Error),
    /// The operation failed.
    Operation {
        /// A `DFC_FFI_READER_*` status.
        status: u32,
        /// The card's code or status, or `0xFF` for silence.
        refusal: u8,
    },
}

impl From<Error> for MifareError {
    fn from(error: Error) -> Self {
        Self::Dfc(error)
    }
}

impl core::fmt::Display for MifareError {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Dfc(error) => error.fmt(formatter),
            Self::Operation { status, refusal } => write!(
                formatter,
                "MIFARE operation failed with status {status}, refusal {refusal:#04x}"
            ),
        }
    }
}

impl std::error::Error for MifareError {}

/// Failure of [`MifareReader::run`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MifareRunError<E> {
    /// The reader or the card.
    Mifare(MifareError),
    /// The transport.
    Transport(E),
}

impl<E: core::fmt::Display> core::fmt::Display for MifareRunError<E> {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Mifare(error) => error.fmt(formatter),
            Self::Transport(error) => write!(formatter, "transport failed: {error}"),
        }
    }
}

impl<E: std::error::Error + 'static> std::error::Error for MifareRunError<E> {}

/// Talks to a card through a radio of the caller's.
pub struct MifareReader {
    raw: NonNull<sys::DfcFfiMifareReader>,
}

// SAFETY: the handle is uniquely owned and operations that change it require `&mut self`.
unsafe impl Send for MifareReader {}

impl MifareReader {
    /// Makes a reader for cards of one type.
    pub fn new(kind: MifareType) -> Result<Self, Error> {
        ensure_mifare_abi()?;
        let mut raw = core::ptr::null_mut();
        status(unsafe { sys::dfc_ffi_mifare_reader_new(kind as u32, &mut raw) })?;
        Ok(Self {
            raw: NonNull::new(raw).ok_or(Error::OutOfMemory)?,
        })
    }

    fn fail(&self, result: i32) -> Result<(), MifareError> {
        if result < 0 {
            status(result)?;
        }
        Err(MifareError::Operation {
            status: result as u32,
            refusal: self.refusal(),
        })
    }

    /// Starts an operation.
    pub fn begin(&mut self, operation: &MifareOperation<'_>) -> Result<(), MifareError> {
        fn optional(content: &[u8]) -> *const u8 {
            if content.is_empty() {
                core::ptr::null()
            } else {
                content.as_ptr()
            }
        }
        let native = sys::DfcFfiMifareOperation {
            operation: operation.op as u32,
            address: operation.address,
            count: operation.count,
            amount: operation.amount,
            option: operation.option,
            key: optional(operation.key),
            key_length: operation.key.len(),
            random: optional(operation.random),
            random_length: operation.random.len(),
            data: optional(operation.data),
            data_length: operation.data.len(),
        };
        match unsafe { sys::dfc_ffi_mifare_reader_begin(self.raw.as_ptr(), &native) } {
            0 => Ok(()),
            result => self.fail(result),
        }
    }

    /// Takes the card's answer, none at first, and returns what to send next, or `None`
    /// when the operation has succeeded.
    pub fn step(
        &mut self,
        answer: Option<&MifareFrame>,
    ) -> Result<Option<MifareFrame>, MifareError> {
        let silence = MifareFrame {
            parity: Some(Vec::new()),
            ..MifareFrame::default()
        };
        let answer = answer.unwrap_or(&silence);
        answer.check()?;
        let (mut request, mut parity) = frame_buffers();
        let mut bits = 0;
        let result = unsafe {
            sys::dfc_ffi_mifare_reader_step(
                self.raw.as_ptr(),
                answer.data.as_ptr(),
                answer.parity_pointer(),
                answer.bits,
                request.as_mut_ptr(),
                parity.as_mut_ptr(),
                request.len(),
                &mut bits,
            )
        };
        if result == sys::DFC_FFI_READER_PENDING as i32 {
            return Ok(Some(MifareFrame::received(request, parity, bits)));
        }
        if result != 0 {
            self.fail(result)?;
        }
        Ok(None)
    }

    /// Carries out one operation and returns what it brought. A transport that fails
    /// aborts the operation, and the card then has to be selected again.
    pub fn run<E>(
        &mut self,
        operation: &MifareOperation<'_>,
        mut transport: impl FnMut(&MifareFrame) -> Result<MifareFrame, E>,
    ) -> Result<Vec<u8>, MifareRunError<E>> {
        self.begin(operation).map_err(MifareRunError::Mifare)?;
        let mut request = self.step(None);
        loop {
            let frame = match request {
                Ok(Some(frame)) => frame,
                Ok(None) => break,
                Err(error) => {
                    self.abort();
                    return Err(MifareRunError::Mifare(error));
                }
            };
            match transport(&frame) {
                Ok(answer) => request = self.step(Some(&answer)),
                Err(error) => {
                    self.abort();
                    return Err(MifareRunError::Transport(error));
                }
            }
        }
        self.result()
            .map_err(|error| MifareRunError::Mifare(error.into()))
    }

    /// Ends an operation whose exchange failed on the way.
    pub fn abort(&mut self) {
        unsafe { sys::dfc_ffi_mifare_reader_abort(self.raw.as_ptr()) };
    }

    /// For a radio that selects cards itself, in place of [`MifareOp::Select`].
    pub fn assume_selected(&mut self, identity: &MifareIdentity) -> Result<(), Error> {
        let mut native = sys::DfcFfiMifareIdentity {
            atqa: identity.atqa,
            sak: identity.sak,
            ..Default::default()
        };
        if identity.uid.len() > native.uid.len() {
            return Err(Error::InvalidArgument);
        }
        native.uid[..identity.uid.len()].copy_from_slice(&identity.uid);
        native.uid_length = identity.uid.len() as u8;
        status(unsafe { sys::dfc_ffi_mifare_reader_assume_selected(self.raw.as_ptr(), &native) })
    }

    /// The card that is selected.
    pub fn identity(&self) -> Result<MifareIdentity, Error> {
        let mut native = sys::DfcFfiMifareIdentity::default();
        status(unsafe { sys::dfc_ffi_mifare_reader_identity(self.raw.as_ptr(), &mut native) })?;
        Ok(MifareIdentity {
            uid: native.uid[..usize::from(native.uid_length).min(native.uid.len())].to_vec(),
            atqa: native.atqa,
            sak: native.sak,
        })
    }

    /// What the last operation brought.
    pub fn result(&self) -> Result<Vec<u8>, Error> {
        sized(|out, capacity, length| unsafe {
            sys::dfc_ffi_mifare_reader_result(self.raw.as_ptr(), out, capacity, length)
        })
    }

    /// Why the card refused: its code or status, or `0xFF` for silence.
    pub fn refusal(&self) -> u8 {
        unsafe { sys::dfc_ffi_mifare_reader_refusal(self.raw.as_ptr()) }
    }

    /// How many times its usual limit the card asked for. Usually zero.
    pub fn extra_time(&self) -> u32 {
        unsafe { sys::dfc_ffi_mifare_reader_extra_time(self.raw.as_ptr()) }
    }
}

impl Drop for MifareReader {
    fn drop(&mut self) {
        unsafe { sys::dfc_ffi_mifare_reader_free(self.raw.as_ptr()) };
    }
}
