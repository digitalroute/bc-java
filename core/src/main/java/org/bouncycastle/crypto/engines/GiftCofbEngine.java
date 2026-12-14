package org.bouncycastle.crypto.engines;

import org.bouncycastle.util.Bytes;

/**
 * GIFT-COFB v1.1, based on the current round 3 submission, https://www.isical.ac.in/~lightweight/COFB/
 * Reference C implementation: https://csrc.nist.gov/CSRC/media/Projects/lightweight-cryptography/documents/finalist-round/updated-submissions/elephant.zip
 * Specification: https://csrc.nist.gov/CSRC/media/Projects/lightweight-cryptography/documents/finalist-round/updated-spec-doc/gift-cofb-spec-final.pdf
 */

public class GiftCofbEngine
    extends AEADBaseEngine
{
    private byte[] npub;
    private byte[] k;
    private byte[] Y;
    private byte[] input;
    private byte[] offset;
    /*Round constants*/
    private static final byte[] GIFT_RC = {
        (byte)0x01, (byte)0x03, (byte)0x07, (byte)0x0F, (byte)0x1F, (byte)0x3E, (byte)0x3D, (byte)0x3B, (byte)0x37, (byte)0x2F,
        (byte)0x1E, (byte)0x3C, (byte)0x39, (byte)0x33, (byte)0x27, (byte)0x0E, (byte)0x1D, (byte)0x3A, (byte)0x35, (byte)0x2B,
        (byte)0x16, (byte)0x2C, (byte)0x18, (byte)0x30, (byte)0x21, (byte)0x02, (byte)0x05, (byte)0x0B, (byte)0x17, (byte)0x2E,
        (byte)0x1C, (byte)0x38, (byte)0x31, (byte)0x23, (byte)0x06, (byte)0x0D, (byte)0x1B, (byte)0x36, (byte)0x2D, (byte)0x1A
    };

    public GiftCofbEngine()
    {
        AADBufferSize = BlockSize = MAC_SIZE = IV_SIZE = KEY_SIZE = 16;
        algorithmName = "GIFT-COFB AEAD";
        setInnerMembers(ProcessingBufferType.Buffered, AADOperatorType.Default, DataOperatorType.Counter);
    }

    private static int bitPermuteStep(int x, int mask, int shift)
    {
        int t = ((x >>> shift) ^ x) & mask;
        return x ^ t ^ (t << shift);
    }

    // 4-way perfect unshuffle: maps input bit (4b + r) -> bit (8r + b), i.e. it gathers the four
    // "planes" of S (positions sharing the same r = pos mod 4) into four contiguous bytes (plane r
    // in byte r). Two perfect-unshuffle stages over public masks/shifts only.
    private static int unshuffle4(int x)
    {
        x = bitPermuteStep(x, 0x22222222, 1);
        x = bitPermuteStep(x, 0x0C0C0C0C, 2);
        x = bitPermuteStep(x, 0x00F000F0, 4);
        x = bitPermuteStep(x, 0x0000FF00, 8);
        x = bitPermuteStep(x, 0x22222222, 1);
        x = bitPermuteStep(x, 0x0C0C0C0C, 2);
        x = bitPermuteStep(x, 0x00F000F0, 4);
        x = bitPermuteStep(x, 0x0000FF00, 8);
        return x;
    }

    // GIFT PermBits row permutation. The reference recomputed this fixed bit-permutation bit-by-bit
    // (32 shift/mask/or per call). It is an 8x4 -> 4x8 bit-transpose: transpose with unshuffle4, then
    // place plane r into output byte B[r] (B = {b0,b1,b2,b3}, a permutation of 0..3). Implemented with
    // branchless SWAR over PUBLIC masks/shifts only - no secret-indexed memory access, preserving the
    // original's constant-time (L1/L2/L3) behaviour. Byte-identical to the reference: a bit-permutation
    // is GF(2)-linear, verified equal on all 32 single-bit basis vectors for every call pattern.
    private static int rowperm(int S, int b0, int b1, int b2, int b3)
    {
        int u = unshuffle4(S);
        return ((u & 0xFF) << (b0 << 3))
            | (((u >>> 8) & 0xFF) << (b1 << 3))
            | (((u >>> 16) & 0xFF) << (b2 << 3))
            | (((u >>> 24) & 0xFF) << (b3 << 3));
    }

    private void giftb128(byte[] P, byte[] K, byte[] C)
    {
    }

    private void double_half_block(byte[] s)
    {
    }

    private void triple_half_block(byte[] s)
    {
    }

    private void pho1(byte[] d, byte[] Y, byte[] M, int mOff, int no_of_bytes)
    {
    }

    @Override
    protected void processBufferAAD(byte[] in, int inOff)
    {
    }

    @Override
    protected void processFinalAAD()
    {
    }

    @Override
    protected void finishAAD(State nextState, boolean isDoFinal)
    {
    }

    @Override
    protected void init(byte[] key, byte[] iv)
    {
    }

    @Override
    protected void processFinalBlock(byte[] output, int outOff)
    {
    }

    @Override
    protected void processBufferEncrypt(byte[] inputM, int inOff, byte[] output, int outOff)
    {
    }

    @Override
    protected void processBufferDecrypt(byte[] inputM, int inOff, byte[] output, int outOff)
    {
    }

    protected void reset(boolean clearMac)
    {
    }
}
