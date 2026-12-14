package org.bouncycastle.crypto.engines;

import org.bouncycastle.util.Pack;

/**
 * The {@code AsconEngine} class provides an implementation of ASCON AEAD version 1.2,
 * based on the official specification available at:
 * <a href="https://ascon.iaik.tugraz.at/">https://ascon.iaik.tugraz.at/</a> and the
 * updated specification document from the NIST competition:
 * <a href="https://csrc.nist.gov/CSRC/media/Projects/lightweight-cryptography/documents/finalist-round/updated-spec-doc/ascon-spec-final.pdf">
 * ASCON Specification (Finalist Round)
 * </a>.
 * <p>
 * This version references the C reference implementation provided by NIST, available at:
 * <a href="https://csrc.nist.gov/CSRC/media/Projects/lightweight-cryptography/documents/finalist-round/updated-submissions/ascon.zip">
 * ASCON C Reference Implementation (NIST Round 2)
 * </a>.
 * </p>
 *
 * @deprecated Now superseded. Please refer to {@link AsconAEAD128} (the SP 800-232 version) for future implementations.
 */

public class AsconEngine
    extends AsconBaseEngine
{
    public enum AsconParameters
    {
        ascon80pq,
        ascon128a,
        ascon128
    }

    private final AsconParameters asconParameters;
    private long K2;

    public AsconEngine(AsconParameters asconParameters)
    {
        this.asconParameters = asconParameters;
        IV_SIZE = MAC_SIZE = 16;
        switch (asconParameters)
        {
        case ascon80pq:
            KEY_SIZE = 20;
            BlockSize = 8;
            ASCON_IV = 0xa0400c0600000000L;
            algorithmName = "Ascon-80pq AEAD";
            break;
        case ascon128a:
            KEY_SIZE = 16;
            BlockSize = 16;
            ASCON_IV = 0x80800c0800000000L;
            algorithmName = "Ascon-128a AEAD";
            break;
        case ascon128:
            KEY_SIZE = 16;
            BlockSize = 8;
            ASCON_IV = 0x80400c0600000000L;
            algorithmName = "Ascon-128 AEAD";
            break;
        default:
            throw new IllegalArgumentException("invalid parameter setting for ASCON AEAD");
        }
        nr = (BlockSize == 8) ? 6 : 8;
        AADBufferSize = BlockSize;
        dsep = 1L;
        setInnerMembers(ProcessingBufferType.Immediate, AADOperatorType.Default, DataOperatorType.Default);
    }

    protected long pad(int i)
    {
        return 0;
    }

    @Override
    protected long loadBytes(byte[] in, int inOff)
    {
        return 0;
    }

    @Override
    protected void setBytes(long n, byte[] bs, int off)
    {
    }

    protected void ascon_aeadinit()
    {
    }

    protected void processFinalAAD()
    {
    }

    protected void processFinalDecrypt(byte[] input, int inLen, byte[] output, int outOff)
    {
    }

    protected void processFinalEncrypt(byte[] input, int inLen, byte[] output, int outOff)
    {
    }

    protected void finishData(State nextState)
    {
    }

    protected void init(byte[] key, byte[] iv)
        throws IllegalArgumentException
    {
    }

    public String getAlgorithmVersion()
    {
        return null;
    }
}