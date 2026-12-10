package dev.applewatchandroid.bridge;

/** Bounded Apple LZFSE decode; only the private authentication process handles trust packets. */
final class NativeLzfse {
    static { System.loadLibrary("watch_lzfse"); }
    private NativeLzfse(){ }
    static byte[] decode(byte[] encoded) {
        if(encoded==null||encoded.length<12||encoded.length>NativeOctagonPacket.MAX)throw new IllegalArgumentException("Invalid compressed Watch packet");
        byte[] result=decodeNative(encoded);
        if(result==null)throw new IllegalArgumentException("Invalid compressed Watch packet");return result;
    }
    private static native byte[] decodeNative(byte[] encoded);
}
