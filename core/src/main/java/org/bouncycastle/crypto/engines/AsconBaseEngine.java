package org.bouncycastle.crypto.engines;

abstract class AsconBaseEngine
    extends AEADBaseEngine
{
    protected int nr;
    protected long K0;
    protected long K1;
    protected long N0;
    protected long N1;
    protected long ASCON_IV;
    AsconPermutationFriend.AsconPermutation p = new AsconPermutationFriend.AsconPermutation();
    protected long dsep; //domain separation

    protected abstract long pad(int i);

    protected abstract long loadBytes(byte[] in, int inOff);

    protected abstract void setBytes(long n, byte[] bs, int off);

    protected abstract void ascon_aeadinit();

    protected void finishAAD(State nextState, boolean isDofinal)
    {
    }

    protected abstract void processFinalDecrypt(byte[] input, int inLen, byte[] output, int outOff);

    protected abstract void processFinalEncrypt(byte[] input, int inLen, byte[] output, int outOff);

    protected void processBufferAAD(byte[] buffer, int inOff)
    {
    }

    @Override
    protected void processFinalBlock(byte[] output, int outOff)
    {
    }

    protected void processBufferDecrypt(byte[] buffer, int bufOff, byte[] output, int outOff)
    {
    }

    protected void processBufferEncrypt(byte[] buffer, int bufOff, byte[] output, int outOff)
    {
    }

    protected void reset(boolean clearMac)
    {
    }

    public abstract String getAlgorithmVersion();
}
