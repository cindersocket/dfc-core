namespace Dfc.Tests;

using System;
using System.IO;
using System.Linq;
using Dfc.Mifare;
using NUnit.Framework;

/// <summary>Each MIFARE reader of this library against its card: login, write, read and refusal.</summary>
[TestFixture]
public class MifareTests
{
    private static readonly byte[] Challenge = [9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24];
    private static readonly byte[] Block = Enumerable.Repeat((byte)0x3C, 16).ToArray();
    private static readonly byte[] Uid = [0x04, 1, 2, 3, 4, 5, 6];
    private static readonly byte[] FactoryKey = Enumerable.Repeat((byte)0xFF, 6).ToArray();

    [OneTimeSetUp]
    public void RequireMifare()
    {
        if (DfcMifare.CardTypes.Count != 0)
        {
            return;
        }

        if (Environment.GetEnvironmentVariable("DFC_EXPECT_MIFARE") is { Length: > 0 })
        {
            Assert.Fail("The native library was built without MIFARE.");
        }

        Assert.Ignore("The native library was built without MIFARE.");
    }

    [Test]
    public void EveryTypeIsBuilt()
    {
        Assert.That(DfcMifare.CardTypes, Is.EqualTo(Enum.GetValues<DfcMifareType>()));
        Assert.That(DfcMifare.ReaderTypes, Is.EqualTo(Enum.GetValues<DfcMifareType>()));
    }

    [TestCase(DfcMifareType.Mini)]
    [TestCase(DfcMifareType.Classic1K)]
    [TestCase(DfcMifareType.Classic4K)]
    [TestCase(DfcMifareType.Gen4)]
    public void ClassicReaderAgainstItsCard(DfcMifareType type)
    {
        using var bench = new Bench(type);
        Assert.That(bench.Card.Type, Is.EqualTo(type));
        var uid = bench.Run(new(DfcMifareOp.Select));
        Assert.That(uid, Is.EqualTo(bench.Reader.Identity.Value.Uid));
        var login = new DfcMifareOperation(DfcMifareOp.Login) { Key = FactoryKey, Random = Challenge[..4] };
        bench.Run(login);
        bench.Run(new(DfcMifareOp.Write) { Address = 1, Data = Block });
        var read = new DfcMifareOperation(DfcMifareOp.Read) { Address = 1, Count = 1 };
        Assert.That(bench.Run(read), Is.EqualTo(Block));
        Assert.That(bench.Card.ExportImage()[16..32], Is.EqualTo(Block));

        // A wrong key is refused, and the card drops out until selected again.
        bench.SelectAgain();
        bench.Refused(login with { Key = new byte[6] });
        bench.Refused(read);
    }

    [TestCase(DfcMifareType.Ultralight, 0)]
    [TestCase(DfcMifareType.UltralightC, 8)]
    [TestCase(DfcMifareType.UltralightEv1, 0)]
    [TestCase(DfcMifareType.UltralightAes, 16)]
    public void UltralightReaderAgainstItsCard(DfcMifareType type, int challenge)
    {
        using var bench = new Bench(type);
        Assert.That(bench.Run(new(DfcMifareOp.Select)), Is.EqualTo(Uid));
        var login = new DfcMifareOperation(DfcMifareOp.Login) { Key = new byte[16], Random = Challenge[..challenge] };
        var password = new DfcMifareOperation(DfcMifareOp.Password) { Key = new byte[4] };
        if (challenge != 0)
        {
            bench.Run(login);
        }

        if (type == DfcMifareType.UltralightEv1)
        {
            bench.Run(password);
        }

        bench.Run(new(DfcMifareOp.Write) { Address = 5, Data = Block[..4] });
        var read = new DfcMifareOperation(DfcMifareOp.Read) { Address = 5, Count = 4 };
        Assert.That(bench.Run(read), Is.EqualTo(Block[..4].Concat(Specimen(type).Image[24..36])));
        bench.SelectAgain();
        if (challenge != 0)
        {
            bench.Refused(login with { Key = Enumerable.Repeat((byte)7, 16).ToArray() });
        }
        else
        {
            var error = bench.Refused(
                type == DfcMifareType.UltralightEv1
                    ? password with { Key = [1, 2, 3, 4] }
                    : read with { Address = 0xC0 });
            Assert.That(error.Kind, Is.EqualTo(DfcProtocolErrorKind.CardStatus));
        }
    }

    [Test]
    public void PlusReaderAgainstItsCard()
    {
        using var bench = new Bench(DfcMifareType.Plus);
        bench.Run(new(DfcMifareOp.Select));
        Assert.That(bench.Run(new(DfcMifareOp.Activate) { Option = 8 }), Is.Not.Empty);
        var login = new DfcMifareOperation(DfcMifareOp.Login)
        {
            Address = 0x4000,
            Option = 1,
            Key = Enumerable.Repeat((byte)0x22, 16).ToArray(),
            Random = Challenge,
        };
        bench.Run(login);
        bench.Run(new(DfcMifareOp.Write) { Address = 1, Data = Block });
        Assert.That(bench.Run(new(DfcMifareOp.Read) { Address = 1, Count = 1 }), Is.EqualTo(Block));
        Assert.That(bench.Refused(login with { Key = new byte[16] }).CardStatus, Is.Not.Zero);
        bench.Run(new(DfcMifareOp.Deselect));
        Assert.That(bench.Card.ExportRecord()[..2], Is.EqualTo(new byte[] { 3, 0x1F }));
    }

    [Test]
    public void MagicCardSettingsNeedThePassword()
    {
        using var bench = new Bench(DfcMifareType.Gen4);
        bench.Run(new(DfcMifareOp.Select));
        var settings = new DfcMifareOperation(DfcMifareOp.Settings) { Address = 0xC6, Key = new byte[4] };
        var found = bench.Run(settings);
        // The card ends its settings with two octets of its own.
        Assert.That(found, Has.Length.EqualTo(32));
        Assert.That(found[..30], Is.EqualTo(Specimen(DfcMifareType.Gen4).Record));
        bench.Refused(settings with { Key = [9, 9, 9, 9] });
    }

    [Test]
    public void ManualStepsAbortAndAssumedSelection()
    {
        using var bench = new Bench(DfcMifareType.Ultralight);
        Assert.That(bench.Reader.Begin(new(DfcMifareOp.Select)).IsSuccess, Is.True);
        var request = bench.Reader.Step().Value;
        while (request.Bits != 0)
        {
            request = bench.Reader.Step(bench.Card.Exchange(request).Value).Value;
        }

        var identity = bench.Reader.Identity.Value;
        Assert.That(identity.Uid, Is.EqualTo(Uid));
        Assert.That(bench.Reader.ExtraTime, Is.Zero);
        var failed = bench.Reader.Run(
            _ => DfcProtocolError.Transport("radio"), new(DfcMifareOp.Read) { Address = 4, Count = 4 });
        Assert.That(failed.Error.Kind, Is.EqualTo(DfcProtocolErrorKind.Transport));
        bench.Refused(new(DfcMifareOp.Halt));
        Assert.That(bench.Reader.AssumeSelected(identity).IsSuccess, Is.True);
        bench.Refused(new(DfcMifareOp.Restore));
        Assert.That(bench.Card.Exchange(new([], [], 8)).IsFailure, Is.True);
        bench.Card.Dispose();
        Assert.Throws<ObjectDisposedException>(() => bench.Card.ExportImage());
    }

    [TestCase("mini")]
    [TestCase("classic-1k")]
    [TestCase("classic-1k-clone")]
    [TestCase("classic-4k-partial")]
    [TestCase("ultralight")]
    [TestCase("ultralight-c")]
    [TestCase("ultralight-ev1")]
    [TestCase("ultralight-aes")]
    [TestCase("plus")]
    [TestCase("ultimate-magic")]
    public void CredentialFilesLoadAndSave(string name)
    {
        var text = File.ReadAllBytes(Example($"v8-{name}.dfc"));
        var binary = File.ReadAllBytes(Example($"v8-{name}.dfcb"));
        foreach (var content in new[] { text, binary })
        {
            var info = DfcMifare.Probe(content).Value;
            Assert.That((info.Version, info.IsText), Is.EqualTo(((byte)8, content == text)));
            using var card = DfcMifareCard.Load(content).Value;
            Assert.That(card.Encode(), Is.EqualTo(binary));
            Assert.That(System.Text.Encoding.UTF8.GetBytes(card.WriteText()), Is.EqualTo(text));
        }

        Assert.That(DfcMifareCard.Load(text.AsSpan(0, 20)).IsFailure, Is.True);
    }

    [Test]
    public void BadOptionsAndFailingRandomSource()
    {
        var options = Specimen(DfcMifareType.Classic1K);
        Assert.That(DfcMifareCard.Create(options with { Image = options.Image[1..] }).IsFailure, Is.True);
        Assert.That(DfcMifareCard.Create(options with { Uid = new byte[8] }).IsFailure, Is.True);
        using var card = DfcMifareCard.Create(options, new BrokenRandom()).Value;
        using var reader = DfcMifareReader.Create(options.Type).Value;
        Assert.That(reader.Run(card.Exchange, new(DfcMifareOp.Select)).IsSuccess, Is.True);
        var result = reader.Run(
            card.Exchange, new(DfcMifareOp.Login) { Key = FactoryKey, Random = Challenge[..4] });
        Assert.That(result.Error.Kind, Is.EqualTo(DfcProtocolErrorKind.RandomSource));
    }

    internal static string Example(string name)
    {
        for (var directory = new DirectoryInfo(TestContext.CurrentContext.TestDirectory);
             directory is not null;
             directory = directory.Parent)
        {
            var path = Path.Combine(directory.FullName, "examples", "credentials", name);
            if (File.Exists(path))
            {
                return path;
            }
        }

        throw new FileNotFoundException(name);
    }

    // A card with a sector or pages that factory keys and passwords open.
    private static DfcMifareCardOptions Specimen(DfcMifareType type)
    {
        var size = type switch
        {
            DfcMifareType.Mini => 320,
            DfcMifareType.Classic1K => 1024,
            DfcMifareType.Ultralight => 64,
            DfcMifareType.UltralightC => 192,
            DfcMifareType.UltralightEv1 => 80,
            DfcMifareType.UltralightAes => 240,
            DfcMifareType.Plus => 2048,
            _ => 4096,
        };
        var image = Enumerable.Range(0, size).Select(i => (byte)((i * 31) + (i / 256))).ToArray();
        byte[]? record = null;
        switch (type)
        {
            case DfcMifareType.UltralightC:
                Array.Clear(image);
                image[0x2A * 4] = 0x30;
                break;
            case DfcMifareType.UltralightAes:
                Array.Clear(image);
                image[(0x29 * 4) + 3] = 0x3C;
                record = new byte[73];
                break;
            case DfcMifareType.Ultralight:
                Array.Clear(image, 8, 8);
                break;
            case DfcMifareType.UltralightEv1:
                Array.Clear(image);
                image[(16 * 4) + 3] = 0xFF;
                record = new byte[73];
                break;
            default:
                image.AsSpan(48, 16).Fill(0xFF);
                new byte[] { 0xFF, 0x07, 0x80, 0x69 }.CopyTo(image, 54);
                break;
        }

        if (type == DfcMifareType.Plus)
        {
            image[48 + 5] = 0x0F;
            record = new byte[1426];
            (record[0], record[1]) = (3, 0x1F);
            record.AsSpan(82, 16).Fill(0x22);
        }

        if (type == DfcMifareType.Gen4)
        {
            record = new byte[30];
            (record[24], record[26], record[28]) = (0x44, 0x08, 0xFF);
            image[0] = 4;
            image[4] = (byte)(image[0] ^ image[1] ^ image[2] ^ image[3]);
        }

        return new DfcMifareCardOptions(type, image)
        {
            Uid = Uid[..(type is DfcMifareType.Mini or DfcMifareType.Classic1K ? 4 : 7)],
            Atqa = [0x44, 0],
            Record = record,
        };
    }

    private sealed class Bench(DfcMifareType type) : IDisposable
    {
        public DfcMifareCard Card { get; } = DfcMifareCard.Create(Specimen(type)).Value;

        public DfcMifareReader Reader { get; } = DfcMifareReader.Create(type).Value;

        public byte[] Run(DfcMifareOperation operation)
        {
            var result = this.Reader.Run(this.Card.Exchange, operation);
            Assert.That(result.IsSuccess, Is.True, () => $"{operation.Op}: {result.Error}");
            return result.Value;
        }

        public DfcProtocolError Refused(DfcMifareOperation operation)
        {
            var result = this.Reader.Run(this.Card.Exchange, operation);
            Assert.That(result.IsFailure, Is.True, $"{operation.Op} was accepted");
            return result.Error;
        }

        public void SelectAgain()
        {
            this.Card.FieldOff();
            this.Run(new(DfcMifareOp.Select));
        }

        public void Dispose()
        {
            this.Card.Dispose();
            this.Reader.Dispose();
        }
    }

    private sealed class BrokenRandom : IDfcRandomSource
    {
        public void Fill(Span<byte> destination) => throw new InvalidOperationException("no entropy");
    }
}
