package org.bouncycastle.crypto.engines;

import java.util.Arrays;

import org.bouncycastle.util.Bytes;
import org.bouncycastle.util.Pack;

/**
 * Elephant AEAD v2, based on the current round 3 submission, https://www.esat.kuleuven.be/cosic/elephant/
 * Reference C implementation: https://github.com/TimBeyne/Elephant
 * Specification: https://csrc.nist.gov/CSRC/media/Projects/lightweight-cryptography/documents/finalist-round/updated-spec-doc/elephant-spec-final.pdf
 */
public class ElephantEngine
    extends AEADBaseEngine
{
    public enum ElephantParameters
    {
        elephant160,
        elephant176,
        elephant200
    }

    private byte[] npub;
    private byte[] expanded_key;
    private int nb_its;
    private byte[] ad;
    private int adOff;
    private int adlen;
    private final byte[] tag_buffer;
    private byte[] previous_mask;
    private byte[] current_mask;
    private byte[] next_mask;
    private final byte[] buffer;
    private final byte[] previous_outputMessage;
    private final Permutation instance;

    public ElephantEngine(ElephantParameters parameters)
    {
        KEY_SIZE = 16;
        IV_SIZE = 12;
        switch (parameters)
        {
        case elephant160:
            BlockSize = 20;
            instance = new Dumbo();
            MAC_SIZE = 8;
            algorithmName = "Elephant 160 AEAD";
            break;
        case elephant176:
            BlockSize = 22;
            instance = new Jumbo();
            algorithmName = "Elephant 176 AEAD";
            MAC_SIZE = 8;
            break;
        case elephant200:
            BlockSize = 25;
            instance = new Delirium();
            algorithmName = "Elephant 200 AEAD";
            MAC_SIZE = 16;
            break;
        default:
            throw new IllegalArgumentException("Invalid parameter settings for Elephant");
        }
        tag_buffer = new byte[BlockSize];
        previous_mask = new byte[BlockSize];
        current_mask = new byte[BlockSize];
        next_mask = new byte[BlockSize];
        buffer = new byte[BlockSize];
        previous_outputMessage = new byte[BlockSize];
        setInnerMembers(ProcessingBufferType.Immediate, AADOperatorType.Stream, DataOperatorType.Counter);
    }

    private interface Permutation
    {
        void permutation(byte[] state);

        void lfsr_step();
    }

    /**
     * The Spongent spread tables depend only on the variant's (nBits, nSBox) -- not on the key,
     * nonce or any per-engine state -- and are 3 * nSBox * 256 longs (about 120KB for Dumbo,
     * 135KB for Jumbo). Building them per ElephantEngine instance dominated short-message use
     * (a fresh engine per 16-byte message measured 2.2x slower than the pre-table code), so they
     * are built once per variant on first use via the initialization-on-demand holder idiom:
     * thread-safe without synchronization, and a variant that is never used is never built.
     */
    private static final class SpongentTables
    {
        private final long[] spreadA;
        private final long[] spreadB;
        private final long[] spreadC;

        SpongentTables(int nBits, int nSBox)
        {
            this.spreadA = new long[nSBox << 8];
            this.spreadB = new long[nSBox << 8];
            this.spreadC = new long[nSBox << 8];
            for (int j = 0; j < nSBox; j++)
            {
                int base = j << 3;
                for (int v = 0; v < 256; v++)
                {
                    int sb = Spongent.sBoxLayer[v] & 0xFF;
                    long a = 0, b = 0, c = 0;
                    for (int k = 0; k < 8; k++)
                    {
                        if (((sb >>> k) & 1) != 0)
                        {
                            int p = base + k;
                            int dst = (p == nBits - 1) ? p : ((p * nBits) >> 2) % (nBits - 1);
                            long bit = 1L << (dst & 63);
                            switch (dst >>> 6)
                            {
                            case 0:
                                a ^= bit;
                                break;
                            case 1:
                                b ^= bit;
                                break;
                            default:
                                c ^= bit;
                                break;
                            }
                        }
                    }
                    int idx = base << 5 | v; // (j<<8)|v  ==  (j<<8) + v
                    spreadA[idx] = a;
                    spreadB[idx] = b;
                    spreadC[idx] = c;
                }
            }
        }
    }

    private static final class DumboTables
    {
        static final SpongentTables INSTANCE = new SpongentTables(160, 20);
    }

    private static final class JumboTables
    {
        static final SpongentTables INSTANCE = new SpongentTables(176, 22);
    }

    private abstract static class Spongent
        implements Permutation
    {
        private final byte lfsrIV;
        private final int nRounds;
        private final int nBits;
        private final int nSBox;
        private static final byte[] sBoxLayer = {
            (byte)0xee, (byte)0xed, (byte)0xeb, (byte)0xe0, (byte)0xe2, (byte)0xe1, (byte)0xe4, (byte)0xef, (byte)0xe7, (byte)0xea, (byte)0xe8, (byte)0xe5, (byte)0xe9, (byte)0xec, (byte)0xe3, (byte)0xe6,
            (byte)0xde, (byte)0xdd, (byte)0xdb, (byte)0xd0, (byte)0xd2, (byte)0xd1, (byte)0xd4, (byte)0xdf, (byte)0xd7, (byte)0xda, (byte)0xd8, (byte)0xd5, (byte)0xd9, (byte)0xdc, (byte)0xd3, (byte)0xd6,
            (byte)0xbe, (byte)0xbd, (byte)0xbb, (byte)0xb0, (byte)0xb2, (byte)0xb1, (byte)0xb4, (byte)0xbf, (byte)0xb7, (byte)0xba, (byte)0xb8, (byte)0xb5, (byte)0xb9, (byte)0xbc, (byte)0xb3, (byte)0xb6,
            (byte)0x0e, (byte)0x0d, (byte)0x0b, (byte)0x00, (byte)0x02, (byte)0x01, (byte)0x04, (byte)0x0f, (byte)0x07, (byte)0x0a, (byte)0x08, (byte)0x05, (byte)0x09, (byte)0x0c, (byte)0x03, (byte)0x06,
            (byte)0x2e, (byte)0x2d, (byte)0x2b, (byte)0x20, (byte)0x22, (byte)0x21, (byte)0x24, (byte)0x2f, (byte)0x27, (byte)0x2a, (byte)0x28, (byte)0x25, (byte)0x29, (byte)0x2c, (byte)0x23, (byte)0x26,
            (byte)0x1e, (byte)0x1d, (byte)0x1b, (byte)0x10, (byte)0x12, (byte)0x11, (byte)0x14, (byte)0x1f, (byte)0x17, (byte)0x1a, (byte)0x18, (byte)0x15, (byte)0x19, (byte)0x1c, (byte)0x13, (byte)0x16,
            (byte)0x4e, (byte)0x4d, (byte)0x4b, (byte)0x40, (byte)0x42, (byte)0x41, (byte)0x44, (byte)0x4f, (byte)0x47, (byte)0x4a, (byte)0x48, (byte)0x45, (byte)0x49, (byte)0x4c, (byte)0x43, (byte)0x46,
            (byte)0xfe, (byte)0xfd, (byte)0xfb, (byte)0xf0, (byte)0xf2, (byte)0xf1, (byte)0xf4, (byte)0xff, (byte)0xf7, (byte)0xfa, (byte)0xf8, (byte)0xf5, (byte)0xf9, (byte)0xfc, (byte)0xf3, (byte)0xf6,
            (byte)0x7e, (byte)0x7d, (byte)0x7b, (byte)0x70, (byte)0x72, (byte)0x71, (byte)0x74, (byte)0x7f, (byte)0x77, (byte)0x7a, (byte)0x78, (byte)0x75, (byte)0x79, (byte)0x7c, (byte)0x73, (byte)0x76,
            (byte)0xae, (byte)0xad, (byte)0xab, (byte)0xa0, (byte)0xa2, (byte)0xa1, (byte)0xa4, (byte)0xaf, (byte)0xa7, (byte)0xaa, (byte)0xa8, (byte)0xa5, (byte)0xa9, (byte)0xac, (byte)0xa3, (byte)0xa6,
            (byte)0x8e, (byte)0x8d, (byte)0x8b, (byte)0x80, (byte)0x82, (byte)0x81, (byte)0x84, (byte)0x8f, (byte)0x87, (byte)0x8a, (byte)0x88, (byte)0x85, (byte)0x89, (byte)0x8c, (byte)0x83, (byte)0x86,
            (byte)0x5e, (byte)0x5d, (byte)0x5b, (byte)0x50, (byte)0x52, (byte)0x51, (byte)0x54, (byte)0x5f, (byte)0x57, (byte)0x5a, (byte)0x58, (byte)0x55, (byte)0x59, (byte)0x5c, (byte)0x53, (byte)0x56,
            (byte)0x9e, (byte)0x9d, (byte)0x9b, (byte)0x90, (byte)0x92, (byte)0x91, (byte)0x94, (byte)0x9f, (byte)0x97, (byte)0x9a, (byte)0x98, (byte)0x95, (byte)0x99, (byte)0x9c, (byte)0x93, (byte)0x96,
            (byte)0xce, (byte)0xcd, (byte)0xcb, (byte)0xc0, (byte)0xc2, (byte)0xc1, (byte)0xc4, (byte)0xcf, (byte)0xc7, (byte)0xca, (byte)0xc8, (byte)0xc5, (byte)0xc9, (byte)0xcc, (byte)0xc3, (byte)0xc6,
            (byte)0x3e, (byte)0x3d, (byte)0x3b, (byte)0x30, (byte)0x32, (byte)0x31, (byte)0x34, (byte)0x3f, (byte)0x37, (byte)0x3a, (byte)0x38, (byte)0x35, (byte)0x39, (byte)0x3c, (byte)0x33, (byte)0x36,
            (byte)0x6e, (byte)0x6d, (byte)0x6b, (byte)0x60, (byte)0x62, (byte)0x61, (byte)0x64, (byte)0x6f, (byte)0x67, (byte)0x6a, (byte)0x68, (byte)0x65, (byte)0x69, (byte)0x6c, (byte)0x63, (byte)0x66
        };

        // The Spongent round (sBoxLayer + bit-permutation pLayer) is data-independent in its
        // routing: source bit p maps to a fixed destination depending only on (nBits), and the
        // sBox is a fixed byte->byte map. The reference recomputed the pLayer destination with an
        // integer multiply+modulo for every one of the 8*nSBox bits, every round. Instead, fold the
        // sBox and the whole bit-scatter for one source byte into a precomputed spread table:
        // spreadX[(j<<8) | v] holds, for source byte position j carrying value v (pre-sBox), the
        // contribution of sBox[v]'s 8 bits to the destination state, packed into three 64-bit lanes
        // (state bytes 0..7 -> lane A, 8..15 -> lane B, 16..nSBox-1 -> lane C; nSBox<=22 so <=176 bits
        // fit in 3 lanes). A round then becomes nSBox table gathers + 3 XOR-accumulates instead of
        // 8*nSBox per-bit modulo+scatter. Byte-identical by construction (same sBox, same routing,
        // same bit destinations - the lanes are just the byte[] state viewed little-endian 8 bytes
        // at a time). The carry add and lfsr step are applied on the packed lanes / scalar as before.
        private final long[] spreadA;
        private final long[] spreadB;
        private final long[] spreadC;
        private final int lastCarryShift;

        Spongent(int nBits, int nSBox, int nRounds, byte lfsrIV, SpongentTables tables)
        {
            this.nRounds = nRounds;
            this.nSBox = nSBox;
            this.lfsrIV = lfsrIV;
            this.nBits = nBits;
            this.lastCarryShift = ((nSBox - 1) - 16) << 3; // bit offset of the last state byte within lane C
            this.spreadA = tables.spreadA;
            this.spreadB = tables.spreadB;
            this.spreadC = tables.spreadC;
        }

        public void permutation(byte[] state)
        {
    }
    }

    private class Dumbo
        extends Spongent
    {
        Dumbo()
        {
            super(160, 20, 80, (byte)0x75, DumboTables.INSTANCE);
        }

        public void lfsr_step()
        {
    }
    }

    private class Jumbo
        extends Spongent
    {
        Jumbo()
        {
            super(176, 22, 90, (byte)0x45, JumboTables.INSTANCE);
        }

        public void lfsr_step()
        {
    }
    }

    private class Delirium
        implements Permutation
    {
        private static final int nRounds = 18;
        private final byte[] KeccakRoundConstants = {
            (byte)0x01, (byte)0x82, (byte)0x8a, (byte)0x00, (byte)0x8b, (byte)0x01, (byte)0x81, (byte)0x09, (byte)0x8a,
            (byte)0x88, (byte)0x09, (byte)0x0a, (byte)0x8b, (byte)0x8b, (byte)0x89, (byte)0x03, (byte)0x02, (byte)0x80
        };

        private final int[] KeccakRhoOffsets = {0, 1, 6, 4, 3, 4, 4, 6, 7, 4, 3, 2, 3, 1, 7, 1, 5, 7, 5, 0, 2, 2, 5, 0, 6};

        public void permutation(byte[] state)
        {
    }

        public void lfsr_step()
        {
    }

        private void KeccakP200Round(byte[] state, int indexRound)
        {
    }

        private int index(int x, int y)
        {
        return 0;
    }
    }

    private byte rotl(byte b)
    {
        return 0;
    }

    // State should be BLOCK_SIZE bytes long
    // Note: input may be equal to output
    private void lfsr_step()
    {
    }

    @Override
    protected void init(byte[] k, byte[] iv)
        throws IllegalArgumentException
    {
    }

    protected void processBufferEncrypt(byte[] input, int inOff, byte[] output, int outOff)
    {
    }

    private void processBuffer(byte[] input, int inOff, byte[] output, int outOff, State encData)
    {
    }

    protected void processBufferDecrypt(byte[] input, int inOff, byte[] output, int outOff)
    {
    }

    private void computeCipherBlock(byte[] input, int inOff, int blockSize, byte[] output, int outOff)
    {
    }

    private void swapMasks()
    {
    }

    private void absorbAAD()
    {
    }

    private void absorbCiphertext()
    {
    }

    protected void processFinalBlock(byte[] output, int outOff)
    {
    }

    @Override
    protected void processBufferAAD(byte[] input, int inOff)
    {
    }

    @Override
    public int getUpdateOutputSize(int len)
    {
        return 0;
    }

    @Override
    public int getOutputSize(int len)
    {
        return 0;
    }

    protected void finishAAD(State nextState, boolean isDoFinal)
    {
    }

    @Override
    protected void processFinalAAD()
    {
    }

    protected void reset(boolean clearMac)
    {
    }

    protected void checkAAD()
    {
    }

    protected boolean checkData(boolean isDofinal)
    {
        return false;
    }

    private void processAADBytes(byte[] output)
    {
    }

    private void processBytes(byte[] m, byte[] output, int outOff, int nb_it, int nblocks_m, int nblocks_c, int mlen,
                              int nblocks_ad)
    {
    }

    public static void xorTo(int len, byte[] x, byte[] y, byte[] z)
    {
        for (int i = 0; i < len; ++i)
        {
            z[i] ^= x[i] ^ y[i];
        }
    }
}
