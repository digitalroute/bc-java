package org.bouncycastle.crypto.engines;

import java.math.BigInteger;
import java.security.SecureRandom;

import org.bouncycastle.crypto.CipherParameters;
import org.bouncycastle.crypto.CryptoServicesRegistrar;
import org.bouncycastle.crypto.DataLengthException;
import org.bouncycastle.crypto.InvalidCipherTextException;
import org.bouncycastle.crypto.digests.SM3Digest;
import org.bouncycastle.crypto.generators.SM9Sm3;
import org.bouncycastle.crypto.paddings.PKCS7Padding;
import org.bouncycastle.crypto.paddings.PaddedBufferedBlockCipher;
import org.bouncycastle.crypto.params.KeyParameter;
import org.bouncycastle.crypto.params.ParametersWithRandom;
import org.bouncycastle.crypto.params.SM9EncMasterPrivateKeyParameters;
import org.bouncycastle.crypto.params.SM9EncMasterPublicKeyParameters;
import org.bouncycastle.crypto.params.SM9EncPrivateKeyParameters;
import org.bouncycastle.crypto.params.SM9EncPublicKeyParameters;
import org.bouncycastle.math.ec.ECPoint;
import org.bouncycastle.math.ec.sm9.Fp12;
import org.bouncycastle.math.ec.sm9.SM9Curve;
import org.bouncycastle.math.ec.sm9.SM9Pairing;
import org.bouncycastle.util.Arrays;
import org.bouncycastle.util.BigIntegers;

/**
 * The SM9 public key encryption algorithm (GM/T 0044.4-2016, clause 7). Two
 * data-encapsulation methods are supported: a KDF-based stream cipher
 * ({@link Mode#STREAM}) and SM4 in ECB mode with PKCS#7 padding
 * ({@link Mode#SM4}). The ciphertext is C = C1 || C3 || C2, where C1 is the
 * G1 point [r]Q_B encoded as x||y, C3 = MAC(K2, C2), and C2 is the encapsulated
 * message.
 * <p>
 * Usage follows the {@link SM2Engine} pattern: construct with the desired mode,
 * {@code init(true, new ParametersWithRandom(recipientKey, random))} to encrypt or
 * {@code init(false, userKey)} to decrypt, then {@link #processBlock(byte[], int, int)}.
 * <p>
 * The mode is the caller's to keep: C1 || C3 || C2 does not record which method produced it, so a
 * ciphertext has to be decrypted by an engine constructed for the mode it was encrypted in. Neither
 * mode produces or accepts a 16-byte C2: the stream mode refuses a 16-byte message, the SM4 mode a
 * message of fewer than 16 bytes, which pads to one block, and both refuse a 16-byte C2 on
 * decryption. A message of fewer than 16 bytes has to be sent in stream mode, and one of exactly
 * 16 bytes in SM4 mode.
 * <p>
 * <b>Usage warning:</b> an identity's encryption key should be used for this algorithm
 * or for the KEM ({@link org.bouncycastle.crypto.kems.SM9KEMExtractor}), but not for
 * both. A deployment needing both has its KGC publish a separate hid for each function,
 * as it already does for the key exchange, so that the two keys are distinct. {@link #init} also
 * refuses for decryption a key declared for the KEM, and one that has been used
 * for it - see {@link SM9EncPrivateKeyParameters#recordUsage(int)}.
 */
public class SM9Engine
{
    /**
     * The GM/T 0044.4-2016 data-encapsulation method. (A constants class rather than
     * an enum so the single source also compiles for the legacy pre-Java-5
     * distributions.)
     */
    public static final class Mode
    {
        /** KDF-based stream cipher (XOR) encapsulation (method a). */
        public static final Mode STREAM = new Mode();
        /**
         * SM4/ECB/PKCS#7 block cipher encapsulation (method b), with no IV.
         * <p>
         * The three texts of the standard do not agree on what this method puts on the wire, and
         * the choice here is the one the Chinese edition's own worked example makes. GM/T 0044.4-2016
         * (Chinese) says only C2 = Enc(K1, M), naming no mode, IV or padding, and its companion
         * example, GM/T 0044.5-2016 Annex D.1, is SM4-ECB with PKCS#5 padding and no IV. The
         * official English translation adds a zero IV that is not transmitted and PKCS#7 padding,
         * and its Annex D.1 example is SM4-CBC. GB/T 38635.2-2020 9.2 places a 16-byte IV at the
         * front of C2 and allows any GB/T 17964 mode, and its example is CBC with a zero IV.
         * <p>
         * A peer built from the English edition or from GB/T 38635.2 therefore does not
         * interoperate with this mode. Agree the edition out of band.
         */
        public static final Mode SM4 = new Mode();

        private Mode()
        {
        }
    }

    private static final int K2_LEN = 32; // K2_len = 256 bits

    /**
     * Draws of r allowed for one encryption. A draw is discarded when it falls outside [1, N-1],
     * which a draw of N's bit length does with probability under 0.29, or when the derived K1 comes
     * out all zero, the standard's own retry, with probability 2^-(8 * K1_len). Needing this many
     * draws in a row has a probability below 2^-220, so reaching it means the random source is not
     * producing usable values rather than that the draws were unlucky.
     */
    private static final int MAX_REDRAWS = 128;

    /**
     * Largest K1 length the KDF can be asked for. In stream mode K1 is as long as the message, so
     * the KDF length (K1_len + K2_len) * 8 is driven by a caller- or wire-supplied size; past this
     * it overflows int and {@link SM9Sm3#kdf} sizes its output buffer from a negative length,
     * raising NegativeArraySizeException rather than the InvalidCipherTextException this engine
     * declares. The SM4 mode is unaffected - its K1 is a fixed 16 bytes.
     */
    private static final int MAX_K1_LEN = (Integer.MAX_VALUE / 8) - K2_LEN;

    /**
     * K1_len for the SM4 method: the SM4 key, 128 bits. It is also the one C2 length neither mode
     * produces or accepts: the stream mode refuses a 16-byte message and the SM4 mode a message of
     * fewer than 16 bytes, which pads to one block, and both refuse a 16-byte C2 on decryption. The
     * restriction covers both modes in both directions, and SM9EngineTest holds the engine to it.
     */
    private static final int SM4_K1_LEN = 16;

    private final Mode mode;

    private boolean forEncryption;
    private SM9EncPublicKeyParameters recipient;
    private SM9EncPrivateKeyParameters userKey;
    private SecureRandom random;

    /**
     * Base constructor: SM4 data encapsulation ({@link Mode#SM4}).
     */
    public SM9Engine()
    {
        this(Mode.SM4);
    }

    public SM9Engine(Mode mode)
    {
        if (mode == null)
        {
            throw new IllegalArgumentException("mode cannot be null");
        }
        this.mode = mode;
    }

    /**
     * Initialise the engine. For encryption pass the recipient's
     * {@link SM9EncPublicKeyParameters}, optionally wrapped in a
     * {@link ParametersWithRandom}; for decryption pass the user's
     * {@link SM9EncPrivateKeyParameters}. A recipient key formed under
     * {@link SM9EncMasterPrivateKeyParameters#HID_EXCHANGE}, or a key-exchange user key, is
     * refused: both belong to the key exchange, not to encryption.
     */
    public void init(boolean forEncryption, CipherParameters param)
    {
    }

    /**
     * Return an upper bound for the output produced by {@link #processBlock} on
     * {@code inputLen} input bytes (exact for encryption and stream-mode decryption,
     * an upper bound for SM4-mode decryption, whose padding length is unknown until
     * removed).
     */
    public int getOutputSize(int inputLen)
    {
        return 0;
    }

    public byte[] processBlock(byte[] in, int inOff, int inLen)
        throws InvalidCipherTextException
    {
        return null;
    }

    private byte[] encrypt(byte[] message)
        throws InvalidCipherTextException
    {
        return null;
    }

    private byte[] decrypt(byte[] ciphertext)
        throws InvalidCipherTextException
    {
        return null;
    }

    /**
     * Run the KDF for one encryption or decryption. w is the secret K is derived from, so the array
     * it is serialised into and the KDF input built from it are erased once the KDF has read them,
     * as K, K1 and K2 are erased once they have been used.
     */
    private static byte[] kdf(byte[] c1b, Fp12 w, byte[] identity, int klenBits)
    {
        byte[] wb = SM9Pairing.toBytes(w);
        byte[] z = Arrays.concatenate(c1b, wb, identity);
        try
        {
            return SM9Sm3.kdf(z, klenBits);
        }
        finally
        {
            Arrays.clear(z);
            Arrays.clear(wb);
        }
    }

    private static byte[] xor(byte[] in, byte[] pad)
    {
        byte[] out = new byte[in.length];
        for (int i = 0; i < in.length; ++i)
        {
            out[i] = (byte)(in[i] ^ pad[i]);
        }
        return out;
    }

    private static byte[] sm4(boolean forEncryption, byte[] key, byte[] in)
        throws InvalidCipherTextException
    {
        KeyParameter keyParam = new KeyParameter(key);
        byte[] out = null;
        byte[] result = null;
        try
        {
            PaddedBufferedBlockCipher cipher = new PaddedBufferedBlockCipher(new SM4Engine(), new PKCS7Padding());
            cipher.init(forEncryption, keyParam);
            out = new byte[cipher.getOutputSize(in.length)];
            int len = cipher.processBytes(in, 0, in.length, out, 0);
            len += cipher.doFinal(out, len);
            result = (len == out.length) ? out : Arrays.copyOfRange(out, 0, len);
            return result;
        }
        finally
        {
            // KeyParameter holds its own copy of K1, which erasing K1 does not reach. out is returned
            // as it is when nothing was stripped; otherwise - on decryption, or if the operation
            // failed - it is a working buffer holding the plaintext with its padding, and is erased
            Arrays.clear(keyParam.getKey());
            if (out != result)
            {
                Arrays.clear(out);
            }
        }
    }

    // MAC(K2, Z) = H_v(Z || K2) = SM3(Z || K2) (GM/T 0044.4) - note the key is hashed after the data.
    private static byte[] mac(byte[] k2, byte[] z)
    {
        SM3Digest sm3 = new SM3Digest();
        sm3.update(z, 0, z.length);
        sm3.update(k2, 0, k2.length);
        byte[] out = new byte[32];
        sm3.doFinal(out, 0);
        return out;
    }
}
