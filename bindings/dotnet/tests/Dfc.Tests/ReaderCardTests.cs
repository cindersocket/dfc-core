namespace Dfc.Tests;

using System;
using System.Threading.Tasks;
using Dfc.Credentials;
using Dfc.Reader;
using NUnit.Framework;

[TestFixture]
public sealed class ReaderCardTests
{
    [TestCase(true)]
    [TestCase(false)]
    public async Task NonFirstLogin_ThatResetsTheCounter_NeedsTheCardSetting(bool told)
    {
        var credential = Fixtures.Credential();
        credential = credential with { Card = credential.Card with { Ev2NonFirstResetsCommandCounter = true } };
        using var picc = Fixtures.Picc(credential);
        using var reader = new DfcReader(picc);
        if (told)
        {
            reader.SetCard(DfcReaderCard.NonFirstResetsCommandCounter);
        }

        reader.ClearSession();
        await Fixtures.SelectAsync(reader, Fixtures.AesAid);
        Fixtures.Ok(await reader.AuthenticateEv2FirstAsync(0, Fixtures.AesKey0));
        var read = DfcCommand.ReadData(Fixtures.FileMac, 0, 8);
        Fixtures.Ok(await reader.ExchangeAsync(read, DfcCommunicationMode.Mac));
        Fixtures.Ok(await reader.AuthenticateEv2NonFirstAsync(0, Fixtures.AesKey0));
        Assert.That(reader.Session.Ev2CommandCounter, Is.EqualTo(told ? 0 : 1));

        var after = await reader.ExchangeAsync(read, DfcCommunicationMode.Mac);

        Assert.That(after.IsSuccess, Is.EqualTo(told), () => after.ToString());
    }

    [Test]
    public void SetCard_RejectsAnUnknownBit()
    {
        using var picc = Fixtures.Picc(Fixtures.Credential());
        using var reader = new DfcReader(picc);

        Assert.Throws<ArgumentOutOfRangeException>(() => reader.SetCard((DfcReaderCard)0x80));
    }

    [Test]
    public async Task IsoExchange_ReportsTheStatusWord()
    {
        using var picc = Fixtures.Picc(Fixtures.Credential());
        using var reader = new DfcReader(picc);
        var card = Convert.FromHexString("00A4040C07D2760000850100");

        Fixtures.Ok(await reader.IsoExchangeAsync(card));
        Assert.That(await reader.GetStatusWordAsync(), Is.EqualTo(0x9000));

        var missing = await reader.IsoExchangeAsync(Convert.FromHexString("00A4040C021234"));
        Assert.That(missing.IsFailure, Is.True);
        Assert.That(await reader.GetStatusWordAsync(), Is.EqualTo(0x6A82));

        var data = await reader.DeleteDelegatedApplicationDataAsync(new byte[3], new byte[16]);
        Assert.That(data.IsFailure, Is.True);
    }
}
