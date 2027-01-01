//! Each MIFARE reader of this library against its card: login, write, read and refusal.
//!
//! Run with `--features mifare`, or against a system library that has the cards.

use dfc_core::{
    Error, MifareCard, MifareCardOptions, MifareError, MifareFrame, MifareOp, MifareOperation,
    MifareReader, MifareRunError, MifareType, mifare_reader_types, mifare_types,
    probe_credential_file,
};

const CHALLENGE: [u8; 16] = [
    9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24,
];
const BLOCK: [u8; 16] = [0x3C; 16];
const UID: [u8; 7] = [0x04, 1, 2, 3, 4, 5, 6];
const CARD_ERROR: u32 = 6;

/// A card with a sector or pages that factory keys and passwords open.
struct Specimen {
    kind: MifareType,
    image: Vec<u8>,
    record: Option<Vec<u8>>,
}

impl Specimen {
    fn new(kind: MifareType) -> Self {
        use MifareType::*;
        let size = match kind {
            Mini => 320,
            Classic1K => 1024,
            Classic4K | Gen4 => 4096,
            Ultralight => 64,
            UltralightC => 192,
            UltralightEv1 => 80,
            UltralightAes => 240,
            Plus => 2048,
        };
        let mut image: Vec<u8> = (0..size).map(|i| (i * 31 + i / 256) as u8).collect();
        let mut record = None;
        match kind {
            UltralightC => {
                image.fill(0);
                image[0x2A * 4] = 0x30;
            }
            UltralightAes => {
                image.fill(0);
                image[0x29 * 4 + 3] = 0x3C;
                record = Some(vec![0; 73]);
            }
            Ultralight => image[8..16].fill(0),
            UltralightEv1 => {
                image.fill(0);
                image[16 * 4 + 3] = 0xFF;
                record = Some(vec![0; 73]);
            }
            _ => {
                image[48..64].fill(0xFF);
                image[54..58].copy_from_slice(&[0xFF, 0x07, 0x80, 0x69]);
            }
        }
        if kind == Plus {
            image[48 + 5] = 0x0F;
            let mut bytes = vec![0; 1426];
            (bytes[0], bytes[1]) = (3, 0x1F);
            bytes[82..98].fill(0x22);
            record = Some(bytes);
        }
        if kind == Gen4 {
            let mut bytes = vec![0; 30];
            (bytes[24], bytes[26], bytes[28]) = (0x44, 0x08, 0xFF);
            record = Some(bytes);
            image[0] = 4;
            image[4] = image[0] ^ image[1] ^ image[2] ^ image[3];
        }
        Self {
            kind,
            image,
            record,
        }
    }

    fn options(&self) -> MifareCardOptions<'_> {
        let length = match self.kind {
            MifareType::Mini | MifareType::Classic1K => 4,
            _ => 7,
        };
        let mut options = MifareCardOptions::new(self.kind, &self.image);
        options.uid = &UID[..length];
        options.atqa = [0x44, 0];
        options.record = self.record.as_deref();
        options
    }
}

struct Bench {
    card: MifareCard,
    reader: MifareReader,
}

impl Bench {
    fn new(kind: MifareType) -> Self {
        Self {
            card: MifareCard::new(&Specimen::new(kind).options()).expect("card"),
            reader: MifareReader::new(kind).expect("reader"),
        }
    }

    fn try_run(
        &mut self,
        operation: MifareOperation<'_>,
    ) -> Result<Vec<u8>, MifareRunError<Error>> {
        let card = &mut self.card;
        self.reader
            .run(&operation, |request| card.exchange(request))
    }

    fn run(&mut self, operation: MifareOperation<'_>) -> Vec<u8> {
        self.try_run(operation).expect("operation")
    }

    /// The reader's status and the card's refusal for an operation that must fail.
    fn refused(&mut self, operation: MifareOperation<'_>) -> (u32, u8) {
        match self.try_run(operation) {
            Err(MifareRunError::Mifare(MifareError::Operation { status, refusal })) => {
                (status, refusal)
            }
            other => panic!("not refused: {other:?}"),
        }
    }

    fn select_again(&mut self) {
        self.card.field_off().expect("field off");
        self.run(MifareOperation::new(MifareOp::Select));
    }
}

fn op(kind: MifareOp) -> MifareOperation<'static> {
    MifareOperation::new(kind)
}

#[test]
fn every_type_is_built() {
    assert_eq!(mifare_types(), MifareType::ALL);
    assert_eq!(mifare_reader_types(), MifareType::ALL);
}

#[test]
fn classic_readers_against_their_cards() {
    use MifareType::*;
    for kind in [Mini, Classic1K, Classic4K, Gen4] {
        let mut bench = Bench::new(kind);
        assert_eq!(bench.card.card_type(), Ok(kind));
        let uid = bench.run(op(MifareOp::Select));
        assert_eq!(uid, bench.reader.identity().expect("identity").uid);
        let login = |key| MifareOperation {
            key,
            random: &CHALLENGE[..4],
            ..op(MifareOp::Login)
        };
        bench.run(login(&[0xFF; 6]));
        bench.run(MifareOperation {
            address: 1,
            data: &BLOCK,
            ..op(MifareOp::Write)
        });
        let read = MifareOperation {
            address: 1,
            count: 1,
            ..op(MifareOp::Read)
        };
        assert_eq!(bench.run(read), BLOCK, "{kind:?}");
        assert_eq!(bench.card.export_image().expect("image")[16..32], BLOCK);
        // A wrong key is refused, and the card drops out until selected again.
        bench.select_again();
        bench.refused(login(&[0; 6]));
        bench.refused(read);
    }
}

#[test]
fn ultralight_readers_against_their_cards() {
    use MifareType::*;
    for (kind, challenge) in [
        (Ultralight, 0),
        (UltralightC, 8),
        (UltralightEv1, 0),
        (UltralightAes, 16),
    ] {
        let specimen = Specimen::new(kind);
        let mut bench = Bench::new(kind);
        assert_eq!(bench.run(op(MifareOp::Select)), UID);
        let login = |key| MifareOperation {
            key,
            random: &CHALLENGE[..challenge],
            ..op(MifareOp::Login)
        };
        let password = |key| MifareOperation {
            key,
            ..op(MifareOp::Password)
        };
        if challenge != 0 {
            bench.run(login(&[0; 16]));
        }
        if kind == UltralightEv1 {
            bench.run(password(&[0; 4]));
        }
        bench.run(MifareOperation {
            address: 5,
            data: &BLOCK[..4],
            ..op(MifareOp::Write)
        });
        let read = |address| MifareOperation {
            address,
            count: 4,
            ..op(MifareOp::Read)
        };
        let pages = bench.run(read(5));
        assert_eq!(pages[..4], BLOCK[..4], "{kind:?}");
        assert_eq!(pages[4..], specimen.image[24..36]);
        bench.select_again();
        if challenge != 0 {
            bench.refused(login(&[7; 16]));
        } else if kind == UltralightEv1 {
            assert_eq!(bench.refused(password(&[1, 2, 3, 4])).0, CARD_ERROR);
        } else {
            assert_eq!(bench.refused(read(0xC0)).0, CARD_ERROR);
        }
    }
}

#[test]
fn plus_reader_against_its_card() {
    let mut bench = Bench::new(MifareType::Plus);
    bench.run(op(MifareOp::Select));
    let ats = bench.run(MifareOperation {
        option: 8,
        ..op(MifareOp::Activate)
    });
    assert!(!ats.is_empty());
    let login = |key| MifareOperation {
        address: 0x4000,
        option: 1,
        key,
        random: &CHALLENGE,
        ..op(MifareOp::Login)
    };
    bench.run(login(&[0x22; 16]));
    bench.run(MifareOperation {
        address: 1,
        data: &BLOCK,
        ..op(MifareOp::Write)
    });
    let read = MifareOperation {
        address: 1,
        count: 1,
        ..op(MifareOp::Read)
    };
    assert_eq!(bench.run(read), BLOCK);
    assert_ne!(bench.refused(login(&[0; 16])).1, 0);
    bench.run(op(MifareOp::Deselect));
    assert_eq!(bench.card.export_record().expect("record")[..2], [3, 0x1F]);
}

#[test]
fn magic_card_settings_need_the_password() {
    let mut bench = Bench::new(MifareType::Gen4);
    bench.run(op(MifareOp::Select));
    let settings = |key| MifareOperation {
        address: 0xC6,
        key,
        ..op(MifareOp::Settings)
    };
    let found = bench.run(settings(&[0; 4]));
    // The card ends its settings with two octets of its own.
    assert_eq!(found.len(), 32);
    assert_eq!(
        Some(&found[..30]),
        Specimen::new(MifareType::Gen4).record.as_deref()
    );
    bench.refused(settings(&[9; 4]));
}

#[test]
fn manual_steps_abort_and_assumed_selection() {
    let mut bench = Bench::new(MifareType::Ultralight);
    bench.reader.begin(&op(MifareOp::Select)).expect("begin");
    let mut request = bench.reader.step(None).expect("first step");
    while let Some(frame) = request {
        let answer = bench.card.exchange(&frame).expect("card");
        request = bench.reader.step(Some(&answer)).expect("step");
    }
    let identity = bench.reader.identity().expect("identity");
    assert_eq!(
        (identity.uid.as_slice(), bench.reader.extra_time()),
        (&UID[..], 0)
    );
    let read = MifareOperation {
        address: 4,
        count: 4,
        ..op(MifareOp::Read)
    };
    assert_eq!(
        bench.reader.run(&read, |_| Err::<MifareFrame, _>("radio")),
        Err(MifareRunError::Transport("radio"))
    );
    bench.refused(op(MifareOp::Halt));
    bench.reader.assume_selected(&identity).expect("assume");
    assert_eq!(bench.reader.identity(), Ok(identity));
    bench.refused(op(MifareOp::Restore));
    let short = MifareFrame {
        bits: 8,
        ..MifareFrame::default()
    };
    assert_eq!(bench.card.exchange(&short), Err(Error::InvalidArgument));
}

#[test]
fn credential_files_load_and_save() {
    let directory =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../examples/credentials");
    for name in [
        "mini",
        "classic-1k",
        "classic-1k-clone",
        "classic-4k-partial",
        "ultralight",
        "ultralight-c",
        "ultralight-ev1",
        "ultralight-aes",
        "plus",
        "ultimate-magic",
    ] {
        let text = std::fs::read(directory.join(format!("v8-{name}.dfc"))).expect("text");
        let binary = std::fs::read(directory.join(format!("v8-{name}.dfcb"))).expect("binary");
        for content in [&text, &binary] {
            let info = probe_credential_file(content).expect("probe");
            assert_eq!(
                (info.version, info.is_text),
                (8, content == &text),
                "{name}"
            );
            let card = MifareCard::load(content).expect("load");
            assert_eq!(card.encode().expect("encode"), binary, "{name}");
            assert_eq!(card.write_text().expect("write").as_bytes(), text);
        }
        assert!(MifareCard::load(&text[..20]).is_err());
    }
}

#[test]
fn bad_options_and_failing_random_source() {
    let specimen = Specimen::new(MifareType::Classic1K);
    let mut options = specimen.options();
    options.image = &specimen.image[1..];
    assert_eq!(
        MifareCard::new(&options).err(),
        Some(Error::InvalidArgument)
    );
    let mut bench = Bench::new(MifareType::Classic1K);
    bench.card = MifareCard::with_random(&specimen.options(), |_| Vec::new()).expect("card");
    bench.run(op(MifareOp::Select));
    let login = MifareOperation {
        key: &[0xFF; 6],
        random: &CHALLENGE[..4],
        ..op(MifareOp::Login)
    };
    assert_eq!(
        bench.try_run(login),
        Err(MifareRunError::Transport(Error::RandomSourceFailed))
    );
}
