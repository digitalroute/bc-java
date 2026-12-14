package org.bouncycastle.crypto.engines;

import org.bouncycastle.util.Arrays;
import org.bouncycastle.util.Pack;

/**
 * Grain-128 AEAD, based on the current round 3 submission, https://grain-128aead.github.io/
 */
public class Grain128AEADEngine
    extends AEADBaseEngine
{
    /**
     * Constants
     */
    private static final int STATE_SIZE = 4;

    /**
     * Variables to hold the state of the engine during encryption and
     * decryption
     */
    private byte[] workingKey;
    private byte[] workingIV;
    private final int[] lfsr;
    private final int[] nfsr;
    private final int[] authAcc;
    private final int[] authSr;

    public Grain128AEADEngine()
    {
        algorithmName = "Grain-128 AEAD";
        KEY_SIZE = 16;
        IV_SIZE = 12;
        MAC_SIZE = 8;
        lfsr = new int[STATE_SIZE];
        nfsr = new int[STATE_SIZE];
        authAcc = new int[2];
        authSr = new int[2];
        setInnerMembers(ProcessingBufferType.Immediate, AADOperatorType.Stream, DataOperatorType.StreamCipher);
    }

    /**
     * Initialize a Grain-128AEAD cipher.
     */
    protected void init(byte[] key, byte[] iv)
        throws IllegalArgumentException
    {
    }

    private void initGrain(int[] auth)
    {
    }

    /**
     * Get output from non-linear function g(x).
     *
     * @return Output from NFSR.
     */
    private int getOutputNFSR()
    {
        return 0;
    }

    /**
     * Get output from linear function f(x).
     *
     * @return Output from LFSR.
     */
    private int getOutputLFSR()
    {
        return 0;
    }

    /**
     * Get output from output function h(x).
     *
     * @return y_t.
     */
    private int getOutput()
    {
        return 0;
    }

    /**
     * Shift array 1 bit and add val to index - 1.
     *
     * @param array The array to shift.
     * @param val   The value to shift in.
     */
    private void shift(int[] array, int val)
    {
    }

    private void shift()
    {
    }

    protected void reset(boolean clearMac)
    {
    }

    private void updateInternalState(int mask)
    {
    }

    public int getUpdateOutputSize(int len)
    {
        return 0;
    }

    @Override
    protected void finishAAD(State nextState, boolean isDoFinal)
    {
    }

    @Override
    protected void processFinalBlock(byte[] output, int outOff)
    {
    }

    @Override
    protected void processBufferAAD(byte[] input, int inOff)
    {
    }

    @Override
    protected void processFinalAAD()
    {
    }

    private void absorbAadData(byte[] buf, int off, int len)
    {
    }

    private int getByteKeyStream()
    {
        return 0;
    }

    @Override
    protected void processBufferEncrypt(byte[] input, int inOff, byte[] output, int outOff)
    {
    }

    @Override
    protected void processBufferDecrypt(byte[] input, int inOff, byte[] output, int outOff)
    {
    }
}
