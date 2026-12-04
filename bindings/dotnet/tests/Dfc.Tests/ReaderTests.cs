namespace Dfc.Tests;

using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Threading;
using System.Threading.Tasks;
using CSharpFunctionalExtensions;
using Dfc.Credentials;
using Dfc.Emulation;
using Dfc.Reader;
using NUnit.Framework;

[TestFixture]
public sealed class ReaderTests
{
    [Test]
    public void InactiveSession_UsesNullForFieldsWithoutMeaning()
    {
        using var picc = Fixtures.Picc(Fixtures.Credential());
        using var reader = new DfcReader(picc);

        Assert.Multiple(() =>
        {
            Assert.That(reader.Session.Kind, Is.EqualTo(DfcSessionKind.None));
            Assert.That(reader.Session.KeyNo, Is.Null);
            Assert.That(reader.Session.Ev2CommandCounter, Is.Null);
            Assert.That(reader.Session.Ev2TransactionIdentifier, Is.Null);
            Assert.That(reader.Session.Ev2CardCapabilities, Is.Null);
            Assert.That(reader.Session.Ev2ReaderCapabilities, Is.Null);
            Assert.That(picc.Snapshot().AuthenticatedKeyNo, Is.Null);
        });
    }

    private static async Task ExerciseFilesAsync(DfcReader reader)
    {
        foreach (var (file, mode) in new[]
                 {
                     (Fixtures.FilePlain, DfcCommunicationMode.Plain),
                     (Fixtures.FileMac, DfcCommunicationMode.Mac),
                     (Fixtures.FileFull, DfcCommunicationMode.Full),
                 })
        {
            var read = Fixtures.Ok(await reader.ExchangeAsync(DfcCommand.ReadData(file, 0, 32), mode));
            Assert.That(read.Data, Is.EqualTo(Fixtures.Pattern(file, 32)), $"read of file {file}");

            byte[] payload = [0xDE, 0xAD, 0xBE, 0xEF];
            Fixtures.Ok(await reader.ExchangeAsync(DfcCommand.WriteData(file, 4, payload), mode));
            var back = Fixtures.Ok(await reader.ExchangeAsync(DfcCommand.ReadData(file, 4, 4), mode));
            Assert.That(back.Data, Is.EqualTo(payload), $"write of file {file}");
        }

        foreach (var (file, mode) in new[]
                 {
                     (Fixtures.FileValueMac, DfcCommunicationMode.Mac),
                     (Fixtures.FileValueFull, DfcCommunicationMode.Full),
                 })
        {
            Fixtures.Ok(await reader.ExchangeAsync(DfcCommand.Credit(file, 25), mode));
            Fixtures.Ok(await reader.ExchangeAsync(DfcCommand.CommitTransaction()));
            var value = Fixtures.Ok(await reader.ExchangeAsync(DfcCommand.GetValue(file), mode));
            Assert.That(BitConverter.ToInt32(value.Data), Is.EqualTo(125), $"value of file {file}");
        }

        Assert.That(reader.IsAuthenticated, Is.True);
    }

    [TestCase(DfcAuthenticationMode.Aes, DfcFraming.Iso7816)]
    [TestCase(DfcAuthenticationMode.Aes, DfcFraming.Native)]
    [TestCase(DfcAuthenticationMode.Iso, DfcFraming.Iso7816)]
    [TestCase(DfcAuthenticationMode.D40, DfcFraming.Iso7816)]
    public async Task Session_SecuresEveryFileMode(DfcAuthenticationMode mode, DfcFraming framing)
    {
        using var picc = Fixtures.Picc(Fixtures.Credential());
        using var reader = new DfcReader(picc, framing);
        var (aid, key) = mode switch
        {
            DfcAuthenticationMode.Aes => (Fixtures.AesAid, Fixtures.AesKey0),
            DfcAuthenticationMode.Iso => (Fixtures.IsoAid, Fixtures.TdesKey0),
            _ => (Fixtures.D40Aid, Fixtures.DesKey0),
        };

        await Fixtures.SelectAsync(reader, aid);
        Fixtures.Ok(await reader.AuthenticateAsync(mode, 0, key));
        Assert.That(reader.Session.Kind, Is.EqualTo((DfcSessionKind)mode));
        Assert.That(picc.Snapshot().Authentication, Is.EqualTo(mode));

        await ExerciseFilesAsync(reader);
        Assert.That(picc.IsDirty, Is.True);
    }

    [Test]
    public async Task Ev2Session_SecuresEveryFileMode()
    {
        using var picc = Fixtures.Picc(Fixtures.Credential(DfcGeneration.Ev2, storage: 2048));
        using var reader = new DfcReader(picc);
        await Fixtures.SelectAsync(reader, Fixtures.AesAid);
        Fixtures.Ok(await reader.AuthenticateEv2FirstAsync(0, Fixtures.AesKey0, new byte[6]));
        Assert.That(reader.Session.Kind, Is.EqualTo(DfcSessionKind.Ev2));

        await ExerciseFilesAsync(reader);

        var card = picc.Snapshot().Ev2Session;
        Assert.That(card, Is.Not.Null);
        Assert.That(card!.CommandCounter, Is.EqualTo(reader.Session.Ev2CommandCounter));
        Assert.That(card.CommandCounter, Is.GreaterThan(0));

        var transaction = reader.Session.Ev2TransactionIdentifier;
        var commandCounter = reader.Session.Ev2CommandCounter;
        Fixtures.Ok(await reader.AuthenticateEv2NonFirstAsync(0, Fixtures.AesKey0));
        Assert.That(reader.Session.Ev2TransactionIdentifier, Is.EqualTo(transaction));
        Assert.That(reader.Session.Ev2CommandCounter, Is.EqualTo(commandCounter));
        card = picc.Snapshot().Ev2Session;
        Assert.That(card, Is.Not.Null);
        Assert.That(card!.CommandCounter, Is.EqualTo(commandCounter));
        Assert.That(card.CommandCounter, Is.EqualTo(reader.Session.Ev2CommandCounter));
    }

    [Test]
    public async Task Iso7816MutualAuthentication_UsesEnabledPiccKey()
    {
        var credential = Fixtures.Credential(DfcGeneration.Ev3);
        credential = credential with
        {
            Picc = credential.Picc with
            {
                SupportedAuthenticationCommands = DfcAuthenticationCommands.D40 |
                    DfcAuthenticationCommands.IsoNative | DfcAuthenticationCommands.Iso7816,
                PreferredAuthenticationCommand = DfcAuthenticationCommands.Iso7816,
            },
        };
        using var picc = Fixtures.Picc(credential);
        Assert.That(picc.ExportCredential().Picc.SupportedAuthenticationCommands,
            Is.EqualTo(credential.Picc.SupportedAuthenticationCommands));
        using var reader = new DfcReader(picc);
        Fixtures.Ok(await reader.AuthenticateIso7816Async(
            0, DfcIso7816AuthAlgorithm.Tdea2, new byte[16]));
        Assert.That(reader.IsAuthenticated, Is.True);
    }

    [Test]
    public void PreferredAuthentication_MustBeEnabled()
    {
        var credential = Fixtures.Credential(DfcGeneration.Ev3);
        credential = credential with
        {
            Picc = credential.Picc with
            {
                SupportedAuthenticationCommands = DfcAuthenticationCommands.D40,
                PreferredAuthenticationCommand = DfcAuthenticationCommands.Aes,
            },
        };
        Assert.That(DfcVirtualPicc.Create(credential).IsFailure, Is.True);
    }

    [Test]
    public async Task WrongKey_FailsWithCardStatusAndClearsSession()
    {
        using var picc = Fixtures.Picc(Fixtures.Credential());
        using var reader = new DfcReader(picc);
        await Fixtures.SelectAsync(reader, Fixtures.AesAid);
        Fixtures.Ok(await reader.AuthenticateAsync(DfcAuthenticationMode.Aes, 0, Fixtures.AesKey0));

        var result = await reader.AuthenticateAsync(DfcAuthenticationMode.Aes, 0, Fixtures.AesKey1);

        Assert.That(result.IsFailure, Is.True);
        Assert.That(result.Error.Kind, Is.EqualTo(DfcProtocolErrorKind.CardStatus));
        Assert.That(result.Error.CardStatus, Is.EqualTo((byte)0xAE));
        Assert.That(reader.IsAuthenticated, Is.False);
    }

    [Test]
    public async Task ChangeKey_CarriesOnAndThenEndsTheSession()
    {
        using var picc = Fixtures.Picc(Fixtures.Credential());
        using var reader = new DfcReader(picc);
        await Fixtures.SelectAsync(reader, Fixtures.AesAid);
        Fixtures.Ok(await reader.AuthenticateAsync(DfcAuthenticationMode.Aes, 0, Fixtures.AesKey0));

        var newKey1 = Convert.FromHexString("5A5A5A5A5A5A5A5AA5A5A5A5A5A5A5A5");
        Fixtures.Ok(await reader.ChangeKeyAsync(1, newKey1, Fixtures.AesKey1, aesKey: true, newVersion: 7));
        Assert.That(reader.IsAuthenticated, Is.True);

        var newKey0 = Convert.FromHexString("0F0E0D0C0B0A09080706050403020100");
        Fixtures.Ok(await reader.ChangeKeyAsync(0, newKey0, ReadOnlyMemory<byte>.Empty, aesKey: true, newVersion: 1));
        Assert.That(reader.IsAuthenticated, Is.False);

        Fixtures.Ok(await reader.AuthenticateAsync(DfcAuthenticationMode.Aes, 1, newKey1));
        var exported = picc.ExportCredential();
        Assert.That(exported.Applications[0].Keys[0].Value, Is.EqualTo(newKey0));
        Assert.That(exported.Applications[0].Keys[1].Version, Is.EqualTo((byte)7));
    }

    [Test]
    public async Task GetVersion_IsTheSameUnderASession()
    {
        using var picc = Fixtures.Picc(Fixtures.Credential());
        using var reader = new DfcReader(picc);
        var plain = Fixtures.Ok(await reader.ExchangeAsync(DfcCommand.GetVersion()));

        await Fixtures.SelectAsync(reader, Fixtures.AesAid);
        Fixtures.Ok(await reader.AuthenticateAsync(DfcAuthenticationMode.Aes, 0, Fixtures.AesKey0));
        var secured = Fixtures.Ok(await reader.ExchangeAsync(DfcCommand.GetVersion()));

        Assert.That(secured.Data, Is.EqualTo(plain.Data));
        Fixtures.Ok(await reader.ExchangeAsync(DfcCommand.ReadData(Fixtures.FileMac, 0, 8), DfcCommunicationMode.Mac));
    }

    [Test]
    public async Task ChainedExchange_ReusesOneOutgoingFrameBuffer()
    {
        using var picc = Fixtures.Picc(Fixtures.Credential());
        var recorder = new Recorder(picc);
        using var reader = new DfcReader(recorder);

        Fixtures.Ok(await reader.ExchangeAsync(DfcCommand.GetVersion()));

        Assert.That(recorder.FrameBuffers, Has.Count.GreaterThan(1));
        Assert.That(recorder.FrameBuffers, Is.All.SameAs(recorder.FrameBuffers[0]));
    }

    [Test]
    public async Task ScriptedRandomness_ReplaysTheSameWire()
    {
        async Task<byte[]> Session()
        {
            var script = new byte[64];
            new Random(7).NextBytes(script);
            using var picc = Fixtures.Picc(Fixtures.Credential(), new DfcScriptedRandomSource(script));
            var recorder = new Recorder(picc);
            using var reader = new DfcReader(recorder, DfcFraming.Iso7816, new DfcScriptedRandomSource(script));
            await Fixtures.SelectAsync(reader, Fixtures.AesAid);
            Fixtures.Ok(await reader.AuthenticateAsync(DfcAuthenticationMode.Aes, 0, Fixtures.AesKey0));
            return recorder.Wire.ToArray();
        }

        Assert.That(await Session(), Is.EqualTo(await Session()));
    }

    [Test]
    public async Task TransportFailure_ClearsTheSession()
    {
        using var picc = Fixtures.Picc(Fixtures.Credential());
        var flaky = new Recorder(picc);
        using var reader = new DfcReader(flaky);
        await Fixtures.SelectAsync(reader, Fixtures.AesAid);
        Fixtures.Ok(await reader.AuthenticateAsync(DfcAuthenticationMode.Aes, 0, Fixtures.AesKey0));

        flaky.Fail = true;
        var result = await reader.ExchangeAsync(DfcCommand.GetVersion());

        Assert.That(result.IsFailure, Is.True);
        Assert.That(result.Error.Kind, Is.EqualTo(DfcProtocolErrorKind.Transport));
        Assert.That(reader.IsAuthenticated, Is.False);
    }

    [Test]
    public async Task FieldOff_EndsTheCardSession()
    {
        using var picc = Fixtures.Picc(Fixtures.Credential());
        using var reader = new DfcReader(picc);
        await Fixtures.SelectAsync(reader, Fixtures.AesAid);
        Fixtures.Ok(await reader.AuthenticateAsync(DfcAuthenticationMode.Aes, 0, Fixtures.AesKey0));

        picc.FieldOff();
        Assert.That(picc.Snapshot().Authentication, Is.Null);
        var result = await reader.ExchangeAsync(DfcCommand.GetVersion());
        Assert.That(result.IsFailure, Is.True);
        Assert.That(result.Error.Kind, Is.EqualTo(DfcProtocolErrorKind.NoCard));
    }

    // DFC_FFI_READER_MAX_CLEAR_HEADER_LENGTH in dfc_ffi.h; the native layer owns the bound, so this mirrors it
    // only to probe the edge. The binding must neither narrow nor wrap what the caller passes.
    private const int NativeMaxClearHeader = 10;

    [TestCase(NativeMaxClearHeader + 1)]
    [TestCase(int.MaxValue)]
    [TestCase(int.MinValue)]
    [TestCase(-2)]
    public async Task EncryptedHeaderLength_OutOfRange_IsRefusedAsInvalidAndReaderStaysUsable(int length)
    {
        using var picc = Fixtures.Picc(Fixtures.Credential());
        using var reader = new DfcReader(picc);
        await Fixtures.SelectAsync(reader, Fixtures.AesAid);
        Fixtures.Ok(await reader.AuthenticateAsync(DfcAuthenticationMode.Aes, 0, Fixtures.AesKey0));
        var write = Fixtures.Ok(DfcCommand.WriteData(Fixtures.FileFull, 0, Fixtures.Pattern(7, 16)));

        var refused = await reader.ExchangeAsync(write, DfcCommunicationMode.Full, length);

        Assert.That(refused.IsFailure, Is.True);
        Assert.That(refused.Error.Kind, Is.EqualTo(DfcProtocolErrorKind.Invalid));
        Assert.That(reader.IsAuthenticated, Is.True, "a refused option leaves the session alone");
        // null derives the head from the instruction; the same reader then completes a normal exchange.
        Fixtures.Ok(await reader.ExchangeAsync(write, DfcCommunicationMode.Full, null));
        var read = Fixtures.Ok(await reader.ExchangeAsync(DfcCommand.ReadData(Fixtures.FileFull, 0, 16), DfcCommunicationMode.Full));
        Assert.That(read.Data, Is.EqualTo(Fixtures.Pattern(7, 16)));
    }

    [TestCase(-1)]
    [TestCase(NativeMaxClearHeader)]
    public async Task EncryptedHeaderLength_ValidBoundary_IsAcceptedByTheBinding(int length)
    {
        using var picc = Fixtures.Picc(Fixtures.Credential());
        using var reader = new DfcReader(picc);
        await Fixtures.SelectAsync(reader, Fixtures.AesAid);
        Fixtures.Ok(await reader.AuthenticateAsync(DfcAuthenticationMode.Aes, 0, Fixtures.AesKey0));
        var write = Fixtures.Ok(DfcCommand.WriteData(Fixtures.FileFull, 0, Fixtures.Pattern(7, 16)));

        var result = await reader.ExchangeAsync(write, DfcCommunicationMode.Full, length);

        // The card may judge the odd framing; the binding must not call the argument invalid.
        Assert.That(result.IsSuccess || result.Error.Kind != DfcProtocolErrorKind.Invalid, Is.True);
    }

    private sealed class Recorder(IDfcApduExchange inner) : IDfcApduExchange
    {
        public System.Collections.Generic.List<byte> Wire { get; } = [];

        public List<byte[]> FrameBuffers { get; } = [];

        public bool Fail { get; set; }

        public async ValueTask<Result<byte[], DfcProtocolError>> TransmitAsync(
            ReadOnlyMemory<byte> frame,
            CancellationToken cancellationToken
        )
        {
            if (Fail)
            {
                return DfcProtocolError.Transport("The link dropped.");
            }

            Assert.That(MemoryMarshal.TryGetArray(frame, out var segment), Is.True);
            FrameBuffers.Add(segment.Array!);
            Wire.AddRange(frame.ToArray());
            var answer = await inner.TransmitAsync(frame, cancellationToken).ConfigureAwait(false);
            if (answer.IsSuccess)
            {
                Wire.AddRange(answer.Value);
            }

            return answer;
        }
    }
}
