package org.bouncycastle.crypto.engines;

import org.bouncycastle.util.Arrays;
import org.bouncycastle.util.Pack;

/**
 * Ascon-AEAD128 was introduced in NIST Special Publication (SP) 800-232
 * <p>
 * Additional details and the specification can be found in:
 * <a href="https://csrc.nist.gov/pubs/sp/800/232/final">NIST SP 800-232
 * Ascon-Based Lightweight Cryptography Standards for Constrained Devices</a>.
 * For reference source code and implementation details, please see:
 * <a href="https://github.com/ascon/ascon-c">Reference, highly optimized, masked C and
 * ASM implementations of Ascon (NIST SP 800-232)</a>.
 * </p>
 *
 * @version 1.3
 */
public class AsconAEAD128
    extends AsconBaseEngine
{
    public AsconAEAD128()
    {
        KEY_SIZE = IV_SIZE = MAC_SIZE = AADBufferSize = BlockSize = 16;
        ASCON_IV = 0x00001000808c0001L;
        algorithmName = "Ascon-AEAD128";
        nr = 8;
        dsep = -9223372036854775808L; //0x80L << 56
        macSizeLowerBound = 4;
        setInnerMembers(ProcessingBufferType.Immediate, AADOperatorType.DataLimit, DataOperatorType.DataLimit);
        dataLimitCounter.init(54);
        decryptionFailureCounter = new DecryptionFailureCounter();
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

    private void finishData(State nextState)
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