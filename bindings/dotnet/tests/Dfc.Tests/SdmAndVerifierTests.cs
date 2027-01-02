namespace Dfc.Tests;

using System;
using System.Collections.Generic;
using System.Reflection;
using System.Threading;
using System.Threading.Tasks;
using Dfc.Credentials;
using Dfc.Transactions;
using NUnit.Framework;

[TestFixture]
public sealed class SdmRoundTripTests
{
    private static readonly DfcSdmConfiguration Sdm = new(0xC1, 0xE0FE)
    {
        UidOffset = 8,
        CounterOffset = 22,
        PiccDataOffset = 36,
        MacInputOffset = 8,
        MacOffset = 54,
        EncryptedFileOffset = 36,
        EncryptedFileLength = 16,
        CounterLimit = 1000,
        ReadCounter = 7,
    };

    private static IEnumerable<DfcSdmConfiguration> Configurations() => [Sdm, Sdm with { CounterLimit = null }];

    private static DfcCredential With(DfcSdmConfiguration sdm)
    {
        var credential = Fixtures.Credential(DfcGeneration.Ev3);
        var application = credential.Applications[0];
        var file = application.Files[0] with
        {
            Contents = new DfcFileContents.Data(64, new byte[64], true),
            Sdm = sdm,
        };
        return credential with { Applications = [application with { Files = [file] }] };
    }

    private static DfcSdmConfiguration? SdmOf(DfcCredential credential) => credential.Applications[0].Files[0].Sdm;

    [TestCaseSource(nameof(Configurations))]
    public void BuiltConfiguration_RoundTripsThroughNativeCode(DfcSdmConfiguration sdm)
    {
        var octets = Fixtures.Ok(DfcCredentialCodec.Encode(With(sdm)));
        var decoded = Fixtures.Ok(DfcCredentialCodec.Decode(octets));
        var text = Fixtures.Ok(DfcCredentialCodec.WriteText(decoded));
        var parsed = Fixtures.Ok(DfcCredentialCodec.Parse(text));
        using var picc = Fixtures.Picc(parsed);

        Assert.Multiple(() =>
        {
            Assert.That(SdmOf(decoded), Is.EqualTo(sdm));
            Assert.That(SdmOf(parsed), Is.EqualTo(sdm));
            Assert.That(SdmOf(picc.ExportCredential()), Is.EqualTo(sdm));
        });
    }
}

[TestFixture]
public sealed class TransactionMacVerifierLifetimeTests
{
    [TestCase("add")]
    [TestCase("verify")]
    [TestCase("dispose")]
    public async Task Operations_TakeTurns(string operation)
    {
        using var verifier = Fixtures.Ok(DfcTransactionMacVerifier.Create(new byte[16], new byte[7], 1));
        var gate = (Lock)typeof(DfcTransactionMacVerifier)
            .GetField("gate", BindingFlags.Instance | BindingFlags.NonPublic)!
            .GetValue(verifier)!;
        using var started = new ManualResetEventSlim();
        Task running;
        gate.Enter();
        try
        {
            running = Task.Run(() =>
            {
                started.Set();
                switch (operation)
                {
                    case "add":
                        _ = verifier.AddClearRecord(1);
                        break;
                    case "verify":
                        _ = verifier.Verify(new byte[8]);
                        break;
                    default:
                        verifier.Dispose();
                        break;
                }
            });
            Assert.That(started.Wait(TimeSpan.FromSeconds(5)), Is.True);
            Assert.That(running.Wait(TimeSpan.FromMilliseconds(100)), Is.False);
        }
        finally
        {
            gate.Exit();
        }

        await running.WaitAsync(TimeSpan.FromSeconds(5));
    }
}
