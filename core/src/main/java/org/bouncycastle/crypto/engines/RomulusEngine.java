package org.bouncycastle.crypto.engines;

import org.bouncycastle.crypto.digests.RomulusDigest;
import org.bouncycastle.util.Arrays;
import org.bouncycastle.util.Bytes;

/**
 * Romulus v1.3, based on the current round 3 submission, https://romulusae.github.io/romulus/
 * Reference C implementation: https://github.com/romulusae/romulus
 * Specification: https://csrc.nist.gov/CSRC/media/Projects/lightweight-cryptography/documents/finalist-round/updated-spec-doc/romulus-spec-final.pdf
 */

public class RomulusEngine
    extends AEADBaseEngine
{
    public static class RomulusParameters
    {
        public static final int ROMULUS_M = 0;
        public static final int ROMULUS_N = 1;
        public static final int ROMULUS_T = 2;

        public static final RomulusParameters RomulusM = new RomulusParameters(ROMULUS_M);
        public static final RomulusParameters RomulusN = new RomulusParameters(ROMULUS_N);
        public static final RomulusParameters RomulusT = new RomulusParameters(ROMULUS_T);

        private final int ord;

        RomulusParameters(int ord)
        {
            this.ord = ord;
        }
    }

    private byte[] k;
    private byte[] npub;
    private static final int AD_BLK_LEN_HALF = 16;
    private Instance instance;
    private final byte[] CNT;

    // Packing of data is done as follows (state[i][j] stands for row i and column j):
    // 0  1  2  3
    // 4  5  6  7
    // 8  9 10 11
    //12 13 14 15

    // 8-bit Sbox
    private static final byte[] sbox_8 =
        {
            (byte)0x65, (byte)0x4c, (byte)0x6a, (byte)0x42, (byte)0x4b, (byte)0x63, (byte)0x43, (byte)0x6b, (byte)0x55,
            (byte)0x75, (byte)0x5a, (byte)0x7a, (byte)0x53, (byte)0x73, (byte)0x5b, (byte)0x7b, (byte)0x35, (byte)0x8c,
            (byte)0x3a, (byte)0x81, (byte)0x89, (byte)0x33, (byte)0x80, (byte)0x3b, (byte)0x95, (byte)0x25, (byte)0x98,
            (byte)0x2a, (byte)0x90, (byte)0x23, (byte)0x99, (byte)0x2b, (byte)0xe5, (byte)0xcc, (byte)0xe8, (byte)0xc1,
            (byte)0xc9, (byte)0xe0, (byte)0xc0, (byte)0xe9, (byte)0xd5, (byte)0xf5, (byte)0xd8, (byte)0xf8, (byte)0xd0,
            (byte)0xf0, (byte)0xd9, (byte)0xf9, (byte)0xa5, (byte)0x1c, (byte)0xa8, (byte)0x12, (byte)0x1b, (byte)0xa0,
            (byte)0x13, (byte)0xa9, (byte)0x05, (byte)0xb5, (byte)0x0a, (byte)0xb8, (byte)0x03, (byte)0xb0, (byte)0x0b,
            (byte)0xb9, (byte)0x32, (byte)0x88, (byte)0x3c, (byte)0x85, (byte)0x8d, (byte)0x34, (byte)0x84, (byte)0x3d,
            (byte)0x91, (byte)0x22, (byte)0x9c, (byte)0x2c, (byte)0x94, (byte)0x24, (byte)0x9d, (byte)0x2d, (byte)0x62,
            (byte)0x4a, (byte)0x6c, (byte)0x45, (byte)0x4d, (byte)0x64, (byte)0x44, (byte)0x6d, (byte)0x52, (byte)0x72,
            (byte)0x5c, (byte)0x7c, (byte)0x54, (byte)0x74, (byte)0x5d, (byte)0x7d, (byte)0xa1, (byte)0x1a, (byte)0xac,
            (byte)0x15, (byte)0x1d, (byte)0xa4, (byte)0x14, (byte)0xad, (byte)0x02, (byte)0xb1, (byte)0x0c, (byte)0xbc,
            (byte)0x04, (byte)0xb4, (byte)0x0d, (byte)0xbd, (byte)0xe1, (byte)0xc8, (byte)0xec, (byte)0xc5, (byte)0xcd,
            (byte)0xe4, (byte)0xc4, (byte)0xed, (byte)0xd1, (byte)0xf1, (byte)0xdc, (byte)0xfc, (byte)0xd4, (byte)0xf4,
            (byte)0xdd, (byte)0xfd, (byte)0x36, (byte)0x8e, (byte)0x38, (byte)0x82, (byte)0x8b, (byte)0x30, (byte)0x83,
            (byte)0x39, (byte)0x96, (byte)0x26, (byte)0x9a, (byte)0x28, (byte)0x93, (byte)0x20, (byte)0x9b, (byte)0x29,
            (byte)0x66, (byte)0x4e, (byte)0x68, (byte)0x41, (byte)0x49, (byte)0x60, (byte)0x40, (byte)0x69, (byte)0x56,
            (byte)0x76, (byte)0x58, (byte)0x78, (byte)0x50, (byte)0x70, (byte)0x59, (byte)0x79, (byte)0xa6, (byte)0x1e,
            (byte)0xaa, (byte)0x11, (byte)0x19, (byte)0xa3, (byte)0x10, (byte)0xab, (byte)0x06, (byte)0xb6, (byte)0x08,
            (byte)0xba, (byte)0x00, (byte)0xb3, (byte)0x09, (byte)0xbb, (byte)0xe6, (byte)0xce, (byte)0xea, (byte)0xc2,
            (byte)0xcb, (byte)0xe3, (byte)0xc3, (byte)0xeb, (byte)0xd6, (byte)0xf6, (byte)0xda, (byte)0xfa, (byte)0xd3,
            (byte)0xf3, (byte)0xdb, (byte)0xfb, (byte)0x31, (byte)0x8a, (byte)0x3e, (byte)0x86, (byte)0x8f, (byte)0x37,
            (byte)0x87, (byte)0x3f, (byte)0x92, (byte)0x21, (byte)0x9e, (byte)0x2e, (byte)0x97, (byte)0x27, (byte)0x9f,
            (byte)0x2f, (byte)0x61, (byte)0x48, (byte)0x6e, (byte)0x46, (byte)0x4f, (byte)0x67, (byte)0x47, (byte)0x6f,
            (byte)0x51, (byte)0x71, (byte)0x5e, (byte)0x7e, (byte)0x57, (byte)0x77, (byte)0x5f, (byte)0x7f, (byte)0xa2,
            (byte)0x18, (byte)0xae, (byte)0x16, (byte)0x1f, (byte)0xa7, (byte)0x17, (byte)0xaf, (byte)0x01, (byte)0xb2,
            (byte)0x0e, (byte)0xbe, (byte)0x07, (byte)0xb7, (byte)0x0f, (byte)0xbf, (byte)0xe2, (byte)0xca, (byte)0xee,
            (byte)0xc6, (byte)0xcf, (byte)0xe7, (byte)0xc7, (byte)0xef, (byte)0xd2, (byte)0xf2, (byte)0xde, (byte)0xfe,
            (byte)0xd7, (byte)0xf7, (byte)0xdf, (byte)0xff
        };

    // Tweakey permutation
    private static final byte[] TWEAKEY_P = {9, 15, 8, 13, 10, 14, 12, 11, 0, 1, 2, 3, 4, 5, 6, 7};

    // round constants
    private static final byte[] RC = {
        0x01, 0x03, 0x07, 0x0F, 0x1F, 0x3E, 0x3D, 0x3B, 0x37, 0x2F,
        0x1E, 0x3C, 0x39, 0x33, 0x27, 0x0E, 0x1D, 0x3A, 0x35, 0x2B,
        0x16, 0x2C, 0x18, 0x30, 0x21, 0x02, 0x05, 0x0B, 0x17, 0x2E,
        0x1C, 0x38, 0x31, 0x23, 0x06, 0x0D, 0x1B, 0x36, 0x2D, 0x1A
    };

    public RomulusEngine(RomulusParameters romulusParameters)
    {
        KEY_SIZE = IV_SIZE = MAC_SIZE = BlockSize = AADBufferSize = 16;
        CNT = new byte[7];
        switch (romulusParameters.ord)
        {
        case RomulusParameters.ROMULUS_M:
            algorithmName = "Romulus-M";
            instance = new RomulusM();
            break;
        case RomulusParameters.ROMULUS_N:
            algorithmName = "Romulus-N";
            instance = new RomulusN();
            break;
        case RomulusParameters.ROMULUS_T:
            algorithmName = "Romulus-T";
            AADBufferSize = 32;
            instance = new RomulusT();
            break;
        }
        setInnerMembers(romulusParameters == RomulusParameters.RomulusN ? ProcessingBufferType.Buffered : ProcessingBufferType.Immediate,
            AADOperatorType.Counter,
            romulusParameters == RomulusParameters.RomulusM ? DataOperatorType.Stream : DataOperatorType.Counter);
    }

    private interface Instance
    {
        void processFinalBlock(byte[] output, int outOff);

        void processBufferAAD(byte[] input, int inOff);

        void processFinalAAD();

        void processBufferEncrypt(byte[] input, int inOff, byte[] output, int outOff);

        void processBufferDecrypt(byte[] input, int inOff, byte[] output, int outOff);

        void reset();
    }

    private class RomulusM
        implements Instance
    {
        private final byte[] mac_s = new byte[16];
        private final byte[] mac_CNT = new byte[7];
        private final byte[] s = new byte[16];
        private int offset;
        private boolean twist = true;

        RomulusM()
        {
        }

        @Override
        public void processFinalBlock(byte[] output, int outOff)
        {
    }

        int ad_encryption(byte[] A, int AOff, byte[] s, byte[] k, int adlen, byte[] CNT)
        {
        return 0;
    }

        @Override
        public void processBufferAAD(byte[] input, int inOff)
        {
    }

        @Override
        public void processFinalAAD()
        {
    }

        @Override
        public void processBufferEncrypt(byte[] input, int inOff, byte[] output, int outOff)
        {
    }

        @Override
        public void processBufferDecrypt(byte[] input, int inOff, byte[] output, int outOff)
        {
    }

        @Override
        public void reset()
        {
    }
    }

    private class RomulusN
        implements Instance
    {
        private final byte[] s;
        boolean twist;

        RomulusN()
        {
            s = new byte[AD_BLK_LEN_HALF];
        }

        @Override
        public void processFinalBlock(byte[] output, int outOff)
        {
    }

        @Override
        public void processBufferAAD(byte[] input, int inOff)
        {
    }

        @Override
        public void processFinalAAD()
        {
    }

        @Override
        public void processBufferEncrypt(byte[] input, int inOff, byte[] output, int outOff)
        {
    }

        @Override
        public void processBufferDecrypt(byte[] input, int inOff, byte[] output, int outOff)
        {
    }

        @Override
        public void reset()
        {
    }
    }

    private class RomulusT
        implements Instance
    {
        private final byte[] h = new byte[16];
        private final byte[] g = new byte[16];
        byte[] Z = new byte[16];
        byte[] CNT_Z = new byte[7];
        byte[] LR = new byte[32];
        byte[] T = new byte[16];
        // Initialization function: KDF
        byte[] S = new byte[16];

        @Override
        public void processFinalBlock(byte[] output, int outOff)
        {
    }

        @Override
        public void processBufferAAD(byte[] input, int inOff)
        {
    }

        @Override
        public void processFinalAAD()
        {
    }

        private void processBuffer(byte[] input, int inOff, byte[] output, int outOff)
        {
    }

        private void processAfterAbsorbCiphertext()
        {
    }

        @Override
        public void processBufferEncrypt(byte[] input, int inOff, byte[] output, int outOff)
        {
    }

        @Override
        public void processBufferDecrypt(byte[] input, int inOff, byte[] output, int outOff)
        {
    }

        @Override
        public void reset()
        {
    }
    }

    private static void skinny_128_384_plus_enc(byte[] input, byte[] userkey)
    {
        // Flattened SKINNY-128-384+ state and tweakey: the reference's byte[4][4] state and two
        // byte[3][4][4] tweakey arrays become flat byte[16] / byte[48] (cell [r][c] -> [(r<<2)+c],
        // tweakey [t][r][c] -> [t*16 + (r<<2) + c]). This removes the per-block byte[][]/byte[][][]
        // allocations and the 2D/3D pointer-chase, and the index algebra reduces load/store to plain
        // arraycopy. Byte-identical (same cell values, same step order). The TWEAKEY_P cell index
        // (q<<2)|r equals the permutation entry itself, so the gather indexes kc[pos] directly.
        byte[] state = new byte[16];
        byte[] kc = new byte[48];
        byte[] kt = new byte[48];
        int i, j;
        byte tmp;
        System.arraycopy(input, 0, state, 0, 16);
        System.arraycopy(userkey, 0, kc, 0, 48);
        for (int round = 0; round < 40; round++)
        {
            //SubCell8;
            for (i = 0; i < 16; i++)
            {
                state[i] = sbox_8[state[i] & 0xFF];
            }
            //AddConstants
            state[0] ^= (RC[round] & 0xf);
            state[4] ^= ((RC[round] >>> 4) & 0x3);
            state[8] ^= 0x2;
            //AddKey: apply the subtweakey (rows 0..1) to the internal state
            for (i = 0; i < 8; i++)
            {
                state[i] ^= kc[i] ^ kc[16 + i] ^ kc[32 + i];
            }
            //application of the TWEAKEY permutation
            for (i = 0; i < 16; i++)
            {
                int pos = TWEAKEY_P[i];
                kt[i] = kc[pos];
                kt[16 + i] = kc[16 + pos];
                kt[32 + i] = kc[32 + pos];
            }
            // update the subtweakey states with the LFSRs (rows 0..1 only)
            for (i = 0; i < 8; i++)
            {
                kc[i] = kt[i];
                tmp = kt[16 + i];
                kc[16 + i] = (byte)(((tmp << 1) & 0xFE) ^ ((tmp >>> 7) & 0x01) ^ ((tmp >>> 5) & 0x01));
                tmp = kt[32 + i];
                kc[32 + i] = (byte)(((tmp >>> 1) & 0x7F) ^ ((tmp << 7) & 0x80) ^ ((tmp << 1) & 0x80));
            }
            for (i = 8; i < 16; i++)
            {
                kc[i] = kt[i];
                kc[16 + i] = kt[16 + i];
                kc[32 + i] = kt[32 + i];
            }
            //ShiftRows(state);
            tmp = state[7];
            state[7] = state[6];
            state[6] = state[5];
            state[5] = state[4];
            state[4] = tmp;
            tmp = state[8];
            state[8] = state[10];
            state[10] = tmp;
            tmp = state[9];
            state[9] = state[11];
            state[11] = tmp;
            tmp = state[12];
            state[12] = state[13];
            state[13] = state[14];
            state[14] = state[15];
            state[15] = tmp;
            //MixColumn(state);
            for (j = 0; j < 4; j++)
            {
                state[4 + j] ^= state[8 + j];
                state[8 + j] ^= state[j];
                state[12 + j] ^= state[8 + j];
                tmp = state[12 + j];
                state[12 + j] = state[8 + j];
                state[8 + j] = state[4 + j];
                state[4 + j] = state[j];
                state[j] = tmp;
            }
        }  //The last subtweakey should not be added
        System.arraycopy(state, 0, input, 0, 16);
    }


    // Padding function: pads the byte length of the message mod 16 to the last incomplete block.
// For complete blocks it returns the same block.
    void pad(byte[] m, int mOff, byte[] mp, int l, int len8)
    {
    }

    // G(S): writes only the first len bytes of the key stream, never past what the caller will consume
    void g8A(byte[] s, byte[] c, int cOff, int len)
    {
    }

    // Rho(S,M): pads an M block and outputs S'= M xor S and C = M xor G(S)
    // Inverse-Rho(S,M): pads a C block and outputs S'= C xor G(S) xor S and M = C xor G(S)
    void rho(byte[] m, int mOff, byte[] c, int cOff, byte[] s, int len8)
    {
    }

    // Applies CNT'=2 * CNT (mod GF(2^56)), where GF(2^56) is defined using the irreducible polynomial
// x^56 + x^7 + x^4 + x^2 + 1
    void lfsr_gf56(byte[] CNT)
    {
    }

    // An interface between Romulus and the underlying TBC
    void block_cipher(byte[] s, byte[] K, byte[] T, int tOff, byte[] CNT, byte D)
    {
    }

    private void reset_lfsr_gf56(byte[] CNT)
    {
    }

    public static void hirose_128_128_256(RomulusDigest.Friend friend, byte[] h, byte[] g, byte[] m, int mOff)
    {
        if (null == friend)
        {
            throw new NullPointerException("This method is only for use by RomulusDigest");
        }
        hirose_128_128_256(h, g, m, mOff);
    }

    // The hirose double-block length (DBL) compression function.
    static void hirose_128_128_256(byte[] h, byte[] g, byte[] m, int mOff)
    {
        byte[] key = new byte[48];
        byte[] hh = new byte[16];
        int i;
        // assign the key for the hirose compresison function
        System.arraycopy(g, 0, key, 0, 16);
        System.arraycopy(h, 0, g, 0, 16);
        System.arraycopy(h, 0, hh, 0, 16);
        g[0] ^= 0x01;
        System.arraycopy(m, mOff, key, 16, 32);
        skinny_128_384_plus_enc(h, key);
        skinny_128_384_plus_enc(g, key);
        for (i = 0; i < 16; i++)
        {
            h[i] ^= hh[i];
            g[i] ^= hh[i];
        }
        g[0] ^= 0x01;
    }

    @Override
    protected void init(byte[] key, byte[] iv)
        throws IllegalArgumentException
    {
    }

    protected void finishAAD(State nextState, boolean isDoFinal)
    {
    }

    protected void processBufferAAD(byte[] input, int inOff)
    {
    }

    protected void processFinalAAD()
    {
    }

    @Override
    protected void processFinalBlock(byte[] output, int outOff)
    {
    }

    @Override
    protected void processBufferEncrypt(byte[] input, int inOff, byte[] output, int outOff)
    {
    }

    @Override
    protected void processBufferDecrypt(byte[] input, int inOff, byte[] output, int outOff)
    {
    }

    protected void reset(boolean clearMac)
    {
    }
}
