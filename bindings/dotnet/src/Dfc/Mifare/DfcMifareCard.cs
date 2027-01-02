namespace Dfc.Mifare;

using System;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using CSharpFunctionalExtensions;
using Dfc.Interop;

/// <summary>What a card is made of. Everything is copied.</summary>
/// <param name="Type">The card to be.</param>
/// <param name="Image">Its blocks or pages in order, keys included.</param>
public sealed record DfcMifareCardOptions(DfcMifareType Type, byte[] Image)
{
    /// <summary>4 or 7 octets.</summary>
    public byte[] Uid { get; init; } = [];

    /// <summary>Two octets in transmission order.</summary>
    public byte[] Atqa { get; init; } = new byte[2];

    /// <summary>Select acknowledge. A Plus derives its own.</summary>
    public byte Sak { get; init; }

    /// <summary>What a card keeps outside its blocks or pages.</summary>
    public byte[]? Record { get; init; }

    /// <summary>How the specimen differs from the usual silicon.</summary>
    public DfcMifareBehaviors Behaviors { get; init; }

    /// <summary>For a login with key A.</summary>
    public uint StaticNonce { get; init; }

    /// <summary>For a login with key B.</summary>
    public uint StaticNonceB { get; init; }

    /// <summary>Plus only. Empty selects a default.</summary>
    public byte[] Ats { get; init; } = [];

    /// <summary>With <see cref="DfcMifareBehaviors.HasBackdoorKey" />.</summary>
    public byte[] BackdoorKey { get; init; } = new byte[6];

    /// <summary>One per sector of a Classic with predictable nested challenges.</summary>
    public ushort[] NestedSeeds { get; init; } = [];
}

/// <summary>A MIFARE card in process.</summary>
public sealed unsafe class DfcMifareCard : IDisposable
{
    private readonly Handle handle;
    private readonly Lock gate = new();

    private DfcMifareCard(Handle handle)
    {
        this.handle = handle;
    }

    private delegate int Creator(delegate* unmanaged<nint, byte*, nuint, int> random, nint context, nint* output);

    /// <summary>Makes a card. Pass <paramref name="random" /> only for deterministic tests.</summary>
    public static Result<DfcMifareCard, DfcError> Create(DfcMifareCardOptions options, IDfcRandomSource? random = null)
    {
        ArgumentNullException.ThrowIfNull(options);
        DfcMifare.EnsureCompatible();
        if (options.Uid.Length > 7 || options.Atqa.Length != 2 || options.Ats.Length > Native.DFC_FFI_MIFARE_ATS_MAX
            || options.BackdoorKey.Length != 6)
        {
            return new DfcError(DfcErrorClass.InvalidArgument, "a field of the card has the wrong length");
        }

        return Adopt(random, (callback, context, output) =>
        {
            fixed (byte* image = options.Image)
            fixed (byte* record = options.Record)
            fixed (ushort* seeds = options.NestedSeeds)
            {
                var native = new NativeMifareOptions
                {
                    Type = (uint)options.Type,
                    Behavior = (uint)options.Behaviors,
                    StaticNonce = options.StaticNonce,
                    StaticNonceB = options.StaticNonceB,
                    UidLength = (byte)options.Uid.Length,
                    Sak = options.Sak,
                    Image = image,
                    ImageLength = (nuint)options.Image.Length,
                    Record = record,
                    RecordLength = (nuint)(options.Record?.Length ?? 0),
                    NestedSeeds = options.NestedSeeds.Length == 0 ? null : seeds,
                    NestedSeedCount = (nuint)options.NestedSeeds.Length,
                    Random = callback,
                    RandomContext = context,
                };
                options.Uid.CopyTo(new Span<byte>(native.Uid, 7));
                options.Atqa.CopyTo(new Span<byte>(native.Atqa, 2));
                options.Ats.CopyTo(new Span<byte>(native.Ats, Native.DFC_FFI_MIFARE_ATS_MAX));
                options.BackdoorKey.CopyTo(new Span<byte>(native.BackdoorKey, 6));
                try
                {
                    return Native.dfc_ffi_mifare_create(&native, output);
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(new Span<byte>(native.BackdoorKey, 6));
                }
            }
        });
    }

    /// <summary>The card in a text or binary credential file.</summary>
    public static Result<DfcMifareCard, DfcError> Load(ReadOnlySpan<byte> content, IDfcRandomSource? random = null)
    {
        DfcMifare.EnsureCompatible();
        var copy = content.ToArray();
        NativeError error = default;
        var errorPointer = (nint)(&error);
        try
        {
            var card = Adopt(random, (callback, context, output) =>
            {
                fixed (byte* c = copy)
                {
                    return Native.dfc_ffi_mifare_load(c, (nuint)copy.Length, callback, context, output, (NativeError*)errorPointer);
                }
            });
            if (card.IsSuccess)
            {
                return card;
            }

            var message = Marshal.PtrToStringUTF8((nint)error.Message);
            return DfcError.FromStatus(error.Status, message, (int)error.Line);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(copy);
        }
    }

    /// <summary>The type the card was made as.</summary>
    public DfcMifareType Type
    {
        get
        {
            lock (this.gate)
            {
                uint type = 0;
                _ = Native.dfc_ffi_mifare_type(this.Raw, &type);
                return (DfcMifareType)type;
            }
        }
    }

    private nint Raw
    {
        get
        {
            ObjectDisposedException.ThrowIf(this.handle.IsClosed, this);
            return this.handle.DangerousGetHandle();
        }
    }

    /// <summary>Answers one frame of a reader. Silence is a frame of zero bits.</summary>
    public Result<DfcMifareFrame, DfcProtocolError> Exchange(DfcMifareFrame request)
    {
        ArgumentNullException.ThrowIfNull(request);
        if (!request.Fits())
        {
            return new DfcProtocolError(DfcProtocolErrorKind.Invalid, "The frame is shorter than its bit count.");
        }

        var capacity = (int)Native.dfc_ffi_mifare_frame_capacity();
        var reply = new byte[capacity];
        var parity = new byte[(capacity + 7) / 8];
        nuint bits = 0;
        int status;
        lock (this.gate)
        {
            fixed (byte* data = DfcMifareFrame.Addressable(request.Data))
            fixed (byte* sent = DfcMifareFrame.Addressable(request.Parity))
            fixed (byte* r = reply)
            fixed (byte* p = parity)
            {
                status = Native.dfc_ffi_mifare_exchange(
                    this.Raw, data, sent, (nuint)request.Bits, r, p, (nuint)reply.Length, &bits);
            }
        }

        return status switch
        {
            0 => DfcMifareFrame.Received(reply, parity, bits),
            Native.RandomFailed => new DfcProtocolError(
                DfcProtocolErrorKind.RandomSource, "The card's random source failed."),
            _ => DfcProtocolError.FromReaderStatus((int)Native.DFC_FFI_READER_INVALID, 0),
        };
    }

    /// <summary>Takes the field away.</summary>
    public void FieldOff()
    {
        lock (this.gate)
        {
            _ = Native.dfc_ffi_mifare_field_off(this.Raw);
        }
    }

    /// <summary>The blocks or pages as they stand.</summary>
    public byte[] ExportImage() =>
        this.Output((o, c, l) => Native.dfc_ffi_mifare_export_image(this.Raw, (byte*)o, c, (nuint*)l));

    /// <summary>The record as it stands, empty for cards that keep none.</summary>
    public byte[] ExportRecord() =>
        this.Output((o, c, l) => Native.dfc_ffi_mifare_export_record(this.Raw, (byte*)o, c, (nuint*)l));

    /// <summary>A binary credential file of the card as it stands.</summary>
    public byte[] Encode() =>
        this.Output((o, c, l) => Native.dfc_ffi_mifare_encode(this.Raw, (byte*)o, c, (nuint*)l));

    /// <summary>A text credential file of the card as it stands.</summary>
    public string WriteText() =>
        Encoding.UTF8.GetString(
            this.Output((o, c, l) => Native.dfc_ffi_mifare_write_text(this.Raw, (byte*)o, c, (nuint*)l)));

    /// <summary>Wipes and releases the native card.</summary>
    public void Dispose()
    {
        lock (this.gate)
        {
            this.handle.Dispose();
        }
    }

    private static Result<DfcMifareCard, DfcError> Adopt(IDfcRandomSource? random, Creator create)
    {
        var root = random is null ? default : GCHandle.Alloc(random);
        nint card = 0;
        var status = create(
            random is null ? null : &Emulation.DfcVirtualPicc.RandomTrampoline,
            random is null ? 0 : GCHandle.ToIntPtr(root),
            &card);
        if (status != 0)
        {
            if (root.IsAllocated)
            {
                root.Free();
            }

            return DfcError.FromStatus(status, "the MIFARE card could not be created");
        }

        return new DfcMifareCard(new Handle(card, root));
    }

    private byte[] Output(Func<nint, nuint, nint, int> call)
    {
        lock (this.gate)
        {
            return DfcMifare.Output(call);
        }
    }

    private sealed class Handle : SafeHandle
    {
        private GCHandle root;

        public Handle(nint card, GCHandle root)
            : base(IntPtr.Zero, ownsHandle: true)
        {
            this.root = root;
            this.SetHandle(card);
        }

        public override bool IsInvalid => this.handle == IntPtr.Zero;

        protected override bool ReleaseHandle()
        {
            Native.dfc_ffi_mifare_free(this.handle);
            if (this.root.IsAllocated)
            {
                this.root.Free();
            }

            return true;
        }
    }
}
