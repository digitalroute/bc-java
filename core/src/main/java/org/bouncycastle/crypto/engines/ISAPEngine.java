package org.bouncycastle.crypto.engines;

import org.bouncycastle.util.Arrays;
import org.bouncycastle.util.Bytes;
import org.bouncycastle.util.Pack;

/**
 * ISAP AEAD v2, https://isap.iaik.tugraz.at/
 * https://csrc.nist.gov/CSRC/media/Projects/lightweight-cryptography/documents/finalist-round/updated-spec-doc/isap-spec-final.pdf
 * <p>
 * ISAP AEAD v2 with reference to C Reference Impl from: https://github.com/isap-lwc/isap-code-package
 * </p>
 */
public class ISAPEngine
    extends AEADBaseEngine
{

    public enum IsapType
    {
        ISAP_A_128A,
        ISAP_K_128A,
        ISAP_A_128,
        ISAP_K_128
    }

    public ISAPEngine(IsapType isapType)
    {
        KEY_SIZE = IV_SIZE = MAC_SIZE = 16;
        switch (isapType)
        {
        case ISAP_A_128A:
            ISAPAEAD = new ISAPAEAD_A_128A();
            algorithmName = "ISAP-A-128A AEAD";
            break;
        case ISAP_K_128A:
            ISAPAEAD = new ISAPAEAD_K_128A();
            algorithmName = "ISAP-K-128A AEAD";
            break;
        case ISAP_A_128:
            ISAPAEAD = new ISAPAEAD_A_128();
            algorithmName = "ISAP-A-128 AEAD";
            break;
        case ISAP_K_128:
            ISAPAEAD = new ISAPAEAD_K_128();
            algorithmName = "ISAP-K-128 AEAD";
            break;
        default:
            throw new IllegalArgumentException("Incorrect ISAP parameter");
        }
        AADBufferSize = BlockSize;
        setInnerMembers(ProcessingBufferType.Immediate, AADOperatorType.Default, DataOperatorType.Counter);
    }

    private static final int ISAP_STATE_SZ = 40;
    private byte[] k;
    private byte[] npub;
    private int ISAP_rH;
    private final ISAP_AEAD ISAPAEAD;

    private interface ISAP_AEAD
    {
        void init();

        void reset();

        void absorbMacBlock(byte[] input, int inOff);

        void absorbFinalAADBlock();

        void processEncBlock(byte[] input, int inOff, byte[] output, int outOff);

        void processEncFinalBlock(byte[] output, int outOff);

        void processMACFinal(byte[] input, int inOff, int len, byte[] tag);
    }

    private abstract class ISAPAEAD_A
        implements ISAP_AEAD
    {
        private long[] k64;
        private long[] npub64;
        // protected (not private): assigned by the ISAPAEAD_A subclasses below; a private
        // superclass field is not reachable by bare name from a subclass, so EffectivelyPrivate
        // is a false positive here.
        @SuppressWarnings("EffectivelyPrivate")
        protected long ISAP_IV1_64;
        @SuppressWarnings("EffectivelyPrivate")
        protected long ISAP_IV2_64;
        @SuppressWarnings("EffectivelyPrivate")
        protected long ISAP_IV3_64;
        AsconPermutationFriend.AsconPermutation p;
        AsconPermutationFriend.AsconPermutation mac;

        ISAPAEAD_A()
        {
            ISAP_rH = 64;
            BlockSize = (ISAP_rH + 7) >> 3;
            p = new AsconPermutationFriend.AsconPermutation();
            mac = new AsconPermutationFriend.AsconPermutation();
        }

        public void init()
        {
    }

        abstract void PX1(AsconPermutationFriend.AsconPermutation p);

        abstract void PX2(AsconPermutationFriend.AsconPermutation p);

        public void absorbMacBlock(byte[] input, int inOff)
        {
    }

        public void absorbFinalAADBlock()
        {
    }

        public void processMACFinal(byte[] input, int inOff, int len, byte[] tag)
        {
    }

        private void isap_rk(AsconPermutationFriend.AsconPermutation p, long iv64, byte[] y, int ylen)
        {
    }

        public void processEncBlock(byte[] input, int inOff, byte[] output, int outOff)
        {
    }

        public void processEncFinalBlock(byte[] output, int outOff)
        {
    }

        public void reset()
        {
    }

        private int getLongSize(int x)
        {
        return 0;
    }
    }

    private class ISAPAEAD_A_128A
        extends ISAPAEAD_A
    {
        ISAPAEAD_A_128A()
        {
            ISAP_IV1_64 = 108156764297430540L;
            ISAP_IV2_64 = 180214358335358476L;
            ISAP_IV3_64 = 252271952373286412L;
        }

        void PX1(AsconPermutationFriend.AsconPermutation p)
        {
    }

        void PX2(AsconPermutationFriend.AsconPermutation p)
        {
    }
    }

    private class ISAPAEAD_A_128
        extends ISAPAEAD_A
    {
        ISAPAEAD_A_128()
        {
            ISAP_IV1_64 = 108156764298152972L;
            ISAP_IV2_64 = 180214358336080908L;
            ISAP_IV3_64 = 252271952374008844L;
        }

        void PX1(AsconPermutationFriend.AsconPermutation p)
        {
    }

        void PX2(AsconPermutationFriend.AsconPermutation p)
        {
    }
    }

    private abstract class ISAPAEAD_K
        implements ISAP_AEAD
    {
        final int ISAP_STATE_SZ_CRYPTO_NPUBBYTES = ISAP_STATE_SZ - IV_SIZE;

        // protected (not private): assigned by the ISAPAEAD_K subclasses below; a private
        // superclass field is not reachable by bare name from a subclass, so EffectivelyPrivate
        // is a false positive here.
        @SuppressWarnings("EffectivelyPrivate")
        protected short[] ISAP_IV1_16;
        @SuppressWarnings("EffectivelyPrivate")
        protected short[] ISAP_IV2_16;
        @SuppressWarnings("EffectivelyPrivate")
        protected short[] ISAP_IV3_16;
        private short[] k16;
        private short[] iv16;
        private final int[] KeccakF400RoundConstants = {0x0001, 0x8082, 0x808a, 0x8000, 0x808b, 0x0001, 0x8081, 0x8009,
            0x008a, 0x0088, 0x8009, 0x000a, 0x808b, 0x008b, 0x8089, 0x8003, 0x8002, 0x0080, 0x800a, 0x000a};
        // protected (not private): read by the ISAPAEAD_K subclasses below; a private superclass
        // field is not reachable by bare name from a subclass, so EffectivelyPrivate is a false
        // positive on SX, E and C.
        @SuppressWarnings("EffectivelyPrivate")
        protected short[] SX = new short[25];
        private short[] macSX = new short[25];
        @SuppressWarnings("EffectivelyPrivate")
        protected short[] E = new short[25];
        @SuppressWarnings("EffectivelyPrivate")
        protected short[] C = new short[5];
        private short[] macE = new short[25];
        private short[] macC = new short[5];

        ISAPAEAD_K()
        {
            ISAP_rH = 144;
            BlockSize = (ISAP_rH + 7) >> 3;
        }

        public void init()
        {
    }

        public void reset()
        {
    }

        abstract void PermuteRoundsHX(short[] SX, short[] E, short[] C);

        abstract void PermuteRoundsKX(short[] SX, short[] E, short[] C);

        abstract void PermuteRoundsBX(short[] SX, short[] E, short[] C);

        public void absorbMacBlock(byte[] input, int inOff)
        {
    }

        public void absorbFinalAADBlock()
        {
    }

        void isap_rk(short[] iv16, byte[] y, int ylen, short[] out16, int outlen, short[] C)
        {
    }

        public void processMACFinal(byte[] input, int inOff, int len, byte[] tag)
        {
    }

        public void processEncBlock(byte[] input, int inOff, byte[] output, int outOff)
        {
    }

        public void processEncFinalBlock(byte[] output, int outOff)
        {
    }

        private void byteToShortXor(byte[] input, int inOff, short[] output, int outLen)
        {
    }

        void rounds12X(short[] SX, short[] E, short[] C)
        {
    }

        void rounds_4_18(short[] SX, short[] E, short[] C)
        {
    }

        void rounds_8_18(short[] SX, short[] E, short[] C)
        {
    }

        void rounds_12_18(short[] SX, short[] E, short[] C)
        {
    }

        void prepareThetaX(short[] SX, short[] C)
        {
    }

        private short ROL16(short a, int offset)
        {
        return 0;
    }

        void thetaRhoPiChiIotaPrepareTheta(int i, short[] A, short[] E, short[] C)
        {
    }

        void thetaRhoPiChiIota(short[] A, short[] E, short[] C)
        {
    }
    }

    private class ISAPAEAD_K_128A
        extends ISAPAEAD_K
    {
        ISAPAEAD_K_128A()
        {
            ISAP_IV1_16 = new short[]{-32767, 400, 272, 2056};
            ISAP_IV2_16 = new short[]{-32766, 400, 272, 2056};
            ISAP_IV3_16 = new short[]{-32765, 400, 272, 2056};
        }

        void PermuteRoundsHX(short[] SX, short[] E, short[] C)
        {
    }

        void PermuteRoundsKX(short[] SX, short[] E, short[] C)
        {
    }

        void PermuteRoundsBX(short[] SX, short[] E, short[] C)
        {
    }
    }

    private class ISAPAEAD_K_128
        extends ISAPAEAD_K
    {
        ISAPAEAD_K_128()
        {
            ISAP_IV1_16 = new short[]{-32767, 400, 3092, 3084};
            ISAP_IV2_16 = new short[]{-32766, 400, 3092, 3084};
            ISAP_IV3_16 = new short[]{-32765, 400, 3092, 3084};
        }

        void PermuteRoundsHX(short[] SX, short[] E, short[] C)
        {
    }

        void PermuteRoundsKX(short[] SX, short[] E, short[] C)
        {
    }

        void PermuteRoundsBX(short[] SX, short[] E, short[] C)
        {
    }
    }

    @Override
    protected void init(byte[] key, byte[] iv)
        throws IllegalArgumentException
    {
    }

    protected void processBufferAAD(byte[] input, int inOff)
    {
    }

    protected void processFinalAAD()
    {
    }

    @Override
    protected void finishAAD(State nextState, boolean isDoFinal)
    {
    }

    protected void processBufferEncrypt(byte[] input, int inOff, byte[] output, int outOff)
    {
    }

    protected void processBufferDecrypt(byte[] input, int inOff, byte[] output, int outOff)
    {
    }

    @Override
    protected void processFinalBlock(byte[] output, int outOff)
    {
    }

    protected void reset(boolean clearMac)
    {
    }
}
