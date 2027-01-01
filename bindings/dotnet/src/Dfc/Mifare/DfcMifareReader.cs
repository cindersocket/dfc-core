namespace Dfc.Mifare;

using System;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Threading;
using CSharpFunctionalExtensions;
using Dfc.Interop;

/// <summary>One operation and what it takes. Unused fields stay zero or empty.</summary>
/// <param name="Op">What to do.</param>
public sealed record DfcMifareOperation(DfcMifareOp Op)
{
    /// <summary>Block, page or key number.</summary>
    public uint Address { get; init; }

    /// <summary>How many blocks or pages.</summary>
    public uint Count { get; init; }

    /// <summary>For value operations.</summary>
    public uint Amount { get; init; }

    /// <summary>Variant of the operation.</summary>
    public uint Option { get; init; }

    /// <summary>Key or password.</summary>
    public byte[] Key { get; init; } = [];

    /// <summary>A challenge nobody can predict, for a login.</summary>
    public byte[] Random { get; init; } = [];

    /// <summary>What to write or send.</summary>
    public byte[] Data { get; init; } = [];
}

/// <summary>Carries a reader's frame to a card and brings its answer back.</summary>
public delegate Result<DfcMifareFrame, DfcProtocolError> DfcMifareTransport(DfcMifareFrame request);

/// <summary>
/// Talks to a MIFARE card through a radio of the caller's. <see cref="Run" /> carries out one operation;
/// <see cref="Begin" /> and <see cref="Step" /> do the same by hand. A failure carries the card's refusal in
/// <see cref="DfcProtocolError.CardStatus" />.
/// </summary>
public sealed unsafe class DfcMifareReader : IDisposable
{
    private readonly Handle handle;
    private readonly Lock gate = new();

    private DfcMifareReader(Handle handle)
    {
        this.handle = handle;
    }

    /// <summary>Makes a reader for cards of one type.</summary>
    public static Result<DfcMifareReader, DfcError> Create(DfcMifareType type)
    {
        DfcMifare.EnsureCompatible();
        nint reader = 0;
        var status = Native.dfc_ffi_mifare_reader_new((uint)type, &reader);
        return status != 0
            ? DfcError.FromStatus(status, "the MIFARE reader could not be created")
            : new DfcMifareReader(new Handle(reader));
    }

    private nint Raw
    {
        get
        {
            ObjectDisposedException.ThrowIf(this.handle.IsClosed, this);
            return this.handle.DangerousGetHandle();
        }
    }

    /// <summary>Why the card refused: its code or status, or FF for silence.</summary>
    public byte Refusal
    {
        get
        {
            lock (this.gate)
            {
                return Native.dfc_ffi_mifare_reader_refusal(this.Raw);
            }
        }
    }

    /// <summary>How many times its usual limit the card asked for. Usually zero.</summary>
    public uint ExtraTime
    {
        get
        {
            lock (this.gate)
            {
                return Native.dfc_ffi_mifare_reader_extra_time(this.Raw);
            }
        }
    }

    /// <summary>The card that is selected.</summary>
    public Result<DfcMifareIdentity, DfcProtocolError> Identity
    {
        get
        {
            NativeMifareIdentity native = default;
            lock (this.gate)
            {
                var status = Native.dfc_ffi_mifare_reader_identity(this.Raw, &native);
                if (status != 0)
                {
                    return new DfcProtocolError(DfcProtocolErrorKind.Invalid, "No card is selected.");
                }
            }

            return new DfcMifareIdentity(
                new ReadOnlySpan<byte>(native.Uid, native.UidLength).ToArray(),
                new ReadOnlySpan<byte>(native.Atqa, 2).ToArray(),
                native.Sak);
        }
    }

    /// <summary>Starts an operation.</summary>
    public UnitResult<DfcProtocolError> Begin(DfcMifareOperation operation)
    {
        ArgumentNullException.ThrowIfNull(operation);
        lock (this.gate)
        {
            fixed (byte* key = operation.Key)
            fixed (byte* random = operation.Random)
            fixed (byte* data = operation.Data)
            {
                var native = new NativeMifareOperation
                {
                    Operation = (uint)operation.Op,
                    Address = operation.Address,
                    Count = operation.Count,
                    Amount = operation.Amount,
                    Option = operation.Option,
                    Key = key,
                    KeyLength = (nuint)operation.Key.Length,
                    Random = random,
                    RandomLength = (nuint)operation.Random.Length,
                    Data = data,
                    DataLength = (nuint)operation.Data.Length,
                };
                var status = Native.dfc_ffi_mifare_reader_begin(this.Raw, &native);
                return status == 0 ? UnitResult.Success<DfcProtocolError>() : this.Failure(status);
            }
        }
    }

    /// <summary>
    /// Takes the card's answer, none at first, and returns what to send next. A frame of zero bits means that the
    /// operation has succeeded.
    /// </summary>
    public Result<DfcMifareFrame, DfcProtocolError> Step(DfcMifareFrame? answer = null)
    {
        answer ??= DfcMifareFrame.Silence;
        if (!answer.Fits())
        {
            return new DfcProtocolError(DfcProtocolErrorKind.Invalid, "The frame is shorter than its bit count.");
        }

        var capacity = (int)Native.dfc_ffi_mifare_frame_capacity();
        var request = new byte[capacity];
        var parity = new byte[(capacity + 7) / 8];
        nuint bits = 0;
        lock (this.gate)
        {
            int status;
            fixed (byte* data = DfcMifareFrame.Addressable(answer.Data))
            fixed (byte* received = DfcMifareFrame.Addressable(answer.Parity))
            fixed (byte* r = request)
            fixed (byte* p = parity)
            {
                status = Native.dfc_ffi_mifare_reader_step(
                    this.Raw, data, received, (nuint)answer.Bits, r, p, (nuint)request.Length, &bits);
            }

            if (status is not (0 or (int)Native.DFC_FFI_READER_PENDING))
            {
                return this.Failure(status);
            }
        }

        return DfcMifareFrame.Received(request, parity, bits);
    }

    /// <summary>
    /// Carries out one operation and returns what it brought. A transport that fails aborts it, and the card then has
    /// to be selected again.
    /// </summary>
    public Result<byte[], DfcProtocolError> Run(DfcMifareTransport transport, DfcMifareOperation operation)
    {
        ArgumentNullException.ThrowIfNull(transport);
        lock (this.gate)
        {
            var begun = this.Begin(operation);
            if (begun.IsFailure)
            {
                return begun.Error;
            }

            try
            {
                var request = this.Step();
                while (request.IsSuccess && request.Value.Bits != 0)
                {
                    var answer = transport(request.Value);
                    if (answer.IsFailure)
                    {
                        this.Abort();
                        return answer.Error;
                    }

                    request = this.Step(answer.Value);
                }

                if (request.IsFailure)
                {
                    this.Abort();
                    return request.Error;
                }
            }
            catch
            {
                this.Abort();
                throw;
            }

            return this.ReadResult();
        }
    }

    /// <summary>What the last operation brought.</summary>
    public byte[] ReadResult()
    {
        lock (this.gate)
        {
            return DfcMifare.Output(
                (o, c, l) => Native.dfc_ffi_mifare_reader_result(this.Raw, (byte*)o, c, (nuint*)l));
        }
    }

    /// <summary>Ends an operation whose exchange failed on the way.</summary>
    public void Abort()
    {
        lock (this.gate)
        {
            Native.dfc_ffi_mifare_reader_abort(this.Raw);
        }
    }

    /// <summary>For a radio that selects cards itself, in place of <see cref="DfcMifareOp.Select" />.</summary>
    public UnitResult<DfcProtocolError> AssumeSelected(DfcMifareIdentity identity)
    {
        ArgumentNullException.ThrowIfNull(identity);
        var invalid = new DfcProtocolError(DfcProtocolErrorKind.Invalid, "That is not a valid identity.");
        if (identity.Uid.Length > 10 || identity.Atqa.Length != 2)
        {
            return invalid;
        }

        NativeMifareIdentity native = new() { UidLength = (byte)identity.Uid.Length, Sak = identity.Sak };
        identity.Uid.CopyTo(new Span<byte>(native.Uid, 10));
        identity.Atqa.CopyTo(new Span<byte>(native.Atqa, 2));
        lock (this.gate)
        {
            return Native.dfc_ffi_mifare_reader_assume_selected(this.Raw, &native) == 0
                ? UnitResult.Success<DfcProtocolError>()
                : invalid;
        }
    }

    /// <summary>Wipes and releases the native reader.</summary>
    public void Dispose()
    {
        lock (this.gate)
        {
            this.handle.Dispose();
        }
    }

    private DfcProtocolError Failure(int status) =>
        DfcProtocolError.FromReaderStatus(status, Native.dfc_ffi_mifare_reader_refusal(this.Raw));

    private sealed class Handle : SafeHandle
    {
        public Handle(nint reader)
            : base(IntPtr.Zero, ownsHandle: true)
        {
            this.SetHandle(reader);
        }

        public override bool IsInvalid => this.handle == IntPtr.Zero;

        protected override bool ReleaseHandle()
        {
            Native.dfc_ffi_mifare_reader_free(this.handle);
            return true;
        }
    }
}
